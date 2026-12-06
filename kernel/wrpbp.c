/*
 * wrpbp.c — WRP 数据断点追踪 (观察点 + 命中即写回)
 *
 * 最隐蔽的一族: 不改代码字节, 不动页表映射, 不占 BRP 执行断点, 也不产生
 * 异常信号。只开 WRP 观察点盯住「弹道/朝向向量」那块内存, 游戏每写一次
 * (每帧重算准心), 立刻把它改回目标向量; 可选再走 fpsimd 写 S 寄存器。
 *
 * 隐蔽面: 代码段 / smaps / 页表全干净, 只剩数据值本身与游戏计算不一致。
 *
 * 两个必须处理的坑:
 *   1) 我们自己写回也会命中观察点 -> 递归。per-CPU busy 计数 + 只在
 *      user_mode 命中时写回, 双保险。
 *   2) 12 字节向量一个 WRP 覆盖不全 (arm64 WRP 最大 LEN_8) -> 每个点
 *      只铺 8 字节主事件 (覆盖 x/y), 写回时整段 12 字节一起改。
 *
 * arm64 WRP sync trap 语义（关键）:
 *   watchpoint 在 store **提交前** trap, ELR 指向 store 本身。handler
 *   返回后 CPU 会**重试**这条 store。所以只要命中就必须把 PC +4 跳过,
 *   否则 store 永远提交不了 -> 死循环 -> 目标线程卡死。这一条和
 *   enabled / wrote 都无关，必须无条件执行。
 *
 * 依赖: CONFIG_HAVE_HW_BREAKPOINT + CONFIG_PERF_EVENTS (GKI 默认开)。
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/err.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/percpu.h>
#include <linux/ptrace.h>
#include <linux/jiffies.h>
#include <linux/atomic.h>
#include <linux/thread_info.h>
#include <linux/compat.h>
#include <asm/ptrace.h>
#include <asm/page.h>
#include <asm/memory.h>
#include <asm/fpsimd.h>
#include <asm/sysreg.h>

#include "comm.h"
#include "sym.h"
#include "wrpbp.h"
#include "compat.h"

extern bool g_wind_unloading;
extern bool gyro_holds_breakpoints(void);
extern bool g_wind_fp_writeback;

#define BP_SLOT_MAX       16
#define BP_REC_PER_SLOT   64
#define WRPBP_VEC_BYTES   12
#define WRPBP_EV_PER_SLOT 1
#define WRPBP_MAX_POINTS  2
#define HWBP_MASK_ALL     0x7U
#define WRPBP_RATE_MAX    800

static bool g_wrpbp_khit_warned;
/* 只观察模式: 命中照常记录, 但绝不回写。
 * 两种情况会打开:
 *   1) 该内核不认 exclude_kernel, 回写会自己触发自己 -> 死循环;
 *   2) 上层主动置位, 用来二分"回写本身是否安全"(回写要在 debug 异常里
 *      做 copy_to_user_nofault, 会切 PAN, 是这条路径上风险最高的一步)。 */
static bool g_wrpbp_observe_only;
static bool g_wrp_skip_store = true;
module_param_named(wind_wrp_skip_store, g_wrp_skip_store, bool, 0644);
MODULE_PARM_DESC(wind_wrp_skip_store,
		 "WRP 写回后跳过触发的 store 指令, 默认 1 (修复卡写)");

#define WRPBP_SKIP_MAX    800

static unsigned long wrpbp_skip_pc[BP_SLOT_MAX];
static unsigned long wrpbp_skip_last[BP_SLOT_MAX];
static bool wrpbp_skip_warned[BP_SLOT_MAX];
static u32 wrpbp_skip_cnt[BP_SLOT_MAX];

/* ===================================================================
 * 环形记录
 * =================================================================== */
static void bp_rec_push(void *recs, size_t rec_size, u32 *head, u32 *count,
			const void *rec)
{
	char *base = recs;
	char *dst = base + (*head) * rec_size;

	memcpy(dst, rec, rec_size);
	*head = (*head + 1) % BP_REC_PER_SLOT;
	if (*count < BP_REC_PER_SLOT)
		(*count)++;
}

static u32 bp_rec_read(const void *recs, size_t rec_size, u32 head, u32 count,
		       u32 start_index, void *out, u32 max)
{
	char *base = (char *)recs;
	u32 i, n = 0;

	if (start_index >= count || max == 0)
		return 0;

	for (i = start_index; i < count && n < max; i++) {
		u32 oldest = (head - count + BP_REC_PER_SLOT) % BP_REC_PER_SLOT;
		u32 idx = (oldest + i) % BP_REC_PER_SLOT;

		memcpy((char *)out + n * rec_size, base + idx * rec_size, rec_size);
		n++;
	}
	return n;
}

static int bp_type_to_hw(int type)
{
	switch (type) {
	case BP_TYPE_EXEC:   return HW_BREAKPOINT_X;
	case BP_TYPE_READ:   return HW_BREAKPOINT_R;
	case BP_TYPE_WRITE:  return HW_BREAKPOINT_W;
	case BP_TYPE_RW:     return HW_BREAKPOINT_RW;
	default:             return -1;
	}
}

static int bp_len_to_hw(int len)
{
	switch (len) {
	case 1: return HW_BREAKPOINT_LEN_1;
	case 2: return HW_BREAKPOINT_LEN_2;
	case 4: return HW_BREAKPOINT_LEN_4;
	case 8: return HW_BREAKPOINT_LEN_8;
	default: return -1;
	}
}

struct wrpbp_slot {
	uint64_t watch_addr;
	uint32_t watch_len;
	uint32_t type;
	uint32_t components;
	uint32_t freg_base;
	uint32_t freg_mask;
	struct perf_event *ev[3];
	uint64_t ev_addr[3];
	uint32_t ev_len[3];
	bool wide[3];
	bool active;
	bool ro;
};

struct wrpbp_vecmod {
	bool enabled;
	u32 mask;
	u32 x, y, z;
	u32 freg_mask;
	u32 freg_width;
	u32 freg_val[CLONEBP_FREG_MAX];
	u64 freg_val64[CLONEBP_FREG_MAX];
	u64 freg_val64_hi[CLONEBP_FREG_MAX];
	u32 fpcr_mask;
	u32 fpcr_val;
	u64 tpidrro_val;
	u64 tpidrro_mask;
};

static struct wrpbp_slot wrpbp_slots[BP_SLOT_MAX];
static struct wrpbp_vecmod wrpbp_vec[BP_SLOT_MAX];
static HWBP_RECORD wrpbp_recs[BP_SLOT_MAX][BP_REC_PER_SLOT];
static u32 wrpbp_head[BP_SLOT_MAX];
static u32 wrpbp_count[BP_SLOT_MAX];
static pid_t wrpbp_tgid;
static struct task_struct *wrpbp_task;
static DEFINE_PER_CPU(int, wrpbp_busy);

/* P0-3: 全局互斥锁，保护所有 install/remove/配置变更 */
static DEFINE_MUTEX(wrpbp_lock);

static u32 g_wrpbp_hits, g_wrpbp_writes, g_wrpbp_skips, g_wrpbp_fails;
static u32 g_wrpbp_skipped;
static u64 g_wrpbp_last_hit_pc;
static u32 g_wrpbp_last_rx, g_wrpbp_last_ry, g_wrpbp_last_rz;

static void bpc_note_regs(u32 x, u32 y, u32 z)
{
	g_wrpbp_last_rx = x;
	g_wrpbp_last_ry = y;
	g_wrpbp_last_rz = z;
}

static int wrpbp_apply_vec(int slot)
{
	struct wrpbp_vecmod *v = &wrpbp_vec[slot];
	struct wrpbp_slot *sl = &wrpbp_slots[slot];
	u32 buf[3];
	u32 mask = v->mask ? v->mask : HWBP_MASK_ALL;
	int ret = -EFAULT;

	if (!mask)
		return 0;
	if (sl->ro)
		return 0;

	/* 降级模式: 只记录命中, 不回写。回写会在不支持 exclude_kernel 的内核上
	 * 自己触发自己 -> 无限异常 -> 看门狗重启。 */
	if (READ_ONCE(g_wrpbp_observe_only)) {
		g_wrpbp_skips++;
		return 0;
	}

	if (wind_copy_from_user_nofault(buf, (void __user *)sl->watch_addr,
					WRPBP_VEC_BYTES) != 0)
		goto out;

	if ((!(mask & 0x1) || buf[0] == v->x) &&
	    (!(mask & 0x2) || buf[1] == v->y) &&
	    (!(mask & 0x4) || buf[2] == v->z)) {
		g_wrpbp_skips++;
		return 0;
	}

	if (mask & 0x1)
		buf[0] = v->x;
	if (mask & 0x2)
		buf[1] = v->y;
	if (mask & 0x4)
		buf[2] = v->z;

	ret = (int)wind_copy_to_user_nofault((void __user *)sl->watch_addr, buf,
					     WRPBP_VEC_BYTES);
out:
	if (ret == 0) {
		g_wrpbp_writes++;
		bpc_note_regs(v->x, v->y, v->z);
		return 1;
	}
	g_wrpbp_fails++;
	return 0;
}

static void wrpbp_apply_fregs(int slot)
{
	struct wrpbp_vecmod *v = &wrpbp_vec[slot];
	struct wrpbp_slot *sl = &wrpbp_slots[slot];
	unsigned long fl;
	int k;

	if (!v->freg_mask)
		return;
	if (!g_wind_fp_writeback)
		return;

	preempt_disable();
	if (!test_thread_flag(TIF_FOREIGN_FPSTATE)) {
		if (!wind_fpsimd_preserve_current_state()) {
			preempt_enable();
			return;
		}
	}

	local_irq_save(fl);
	for (k = 0; k < CLONEBP_FREG_MAX; ++k) {
		int rn;
		u64 *v64;

		if (!(v->freg_mask & (1u << k)))
			continue;
		rn = (int)sl->freg_base + k;
		if (rn < 0 || rn > 31)
			continue;
		v64 = (u64 *)&current->thread.uw.fpsimd_state.vregs[rn];
		switch (v->freg_width) {
		case FREG_WIDTH_Q:
			v64[1] = v->freg_val64_hi[k];
			fallthrough;
		case FREG_WIDTH_D:
			v64[0] = v->freg_val64[k];
			break;
		case FREG_WIDTH_S:
		default:
			((u32 *)v64)[0] = v->freg_val[k];
			break;
		}
	}
	set_thread_flag(TIF_FOREIGN_FPSTATE);

	if (v->fpcr_mask) {
		current->thread.uw.fpsimd_state.fpcr =
			(current->thread.uw.fpsimd_state.fpcr & ~v->fpcr_mask) |
			(v->fpcr_val & v->fpcr_mask);
	}

	if (v->tpidrro_mask) {
		u64 old = read_sysreg(tpidrro_el0);
		u64 newv = (old & ~v->tpidrro_mask) |
			   (v->tpidrro_val & v->tpidrro_mask);

		write_sysreg(newv, tpidrro_el0);
		current->thread.uw.tp2_value = newv;
	}
	local_irq_restore(fl);
	preempt_enable();
}

static unsigned long wrpbp_rate_last[BP_SLOT_MAX];
static atomic_t wrpbp_rate_cnt[BP_SLOT_MAX];
static bool wrpbp_rate_warned[BP_SLOT_MAX];

/*
 * P0-1 + P0-2: skip 逻辑从 if (enabled) 提出，改为"命中即 skip"。
 * arm64 WRP sync trap 下：
 *   - 写回成功       → skip 避免被原 store 覆盖 + 避免重试
 *   - 写回失败/未写  → 必须 skip 否则 CPU 重试 store 再次命中 → 死循环
 *   - 频率超限关写回 → 必须 skip，否则死循环
 *   - 用户主动关闭   → 也必须 skip（arm64 现实：WRP 无法"只观察"）
 * 所以不能按 wrote 或 enabled 决定是否 skip。
 */
static void wrpbp_triggered(struct perf_event *bp, struct perf_sample_data *data,
			    struct pt_regs *regs)
{
	int i, j;
	HWBP_RECORD rec;

	if (READ_ONCE(g_wind_unloading))
		return;
	if (wrpbp_tgid && current->tgid != wrpbp_tgid)
		return;
	if (!user_mode(regs)) {
		/* exclude_kernel=1 生效时这里永远进不来; 真进来了说明该内核
		 * 没采纳 exclude_kernel, 记录一次, 后续仍可能卡死 */
		if (!g_wrpbp_khit_warned) {
			g_wrpbp_khit_warned = true;
			pr_warn("wrpbp: 收到内核态观察点命中 (exclude_kernel 未生效?), "
				"该内核上写回可能死循环\n");
		}
		return;
	}
	if (this_cpu_read(wrpbp_busy))
		return;

	for (i = 0; i < BP_SLOT_MAX; i++) {
		if (!wrpbp_slots[i].active)
			continue;
		for (j = 0; j < 3; j++) {
			if (wrpbp_slots[i].ev[j] != bp)
				continue;

			memset(&rec, 0, sizeof(rec));
			rec.trigger_pc = instruction_pointer(regs);
			rec.hit_addr = data ? data->addr : wrpbp_slots[i].watch_addr;
			rec.op_mask = 0x2;
			bp_rec_push(wrpbp_recs[i], sizeof(HWBP_RECORD),
				    &wrpbp_head[i], &wrpbp_count[i], &rec);
			g_wrpbp_hits++;
			g_wrpbp_last_hit_pc = rec.trigger_pc;

			if (wrpbp_vec[i].enabled) {
				unsigned long now = jiffies;
				int wrote = 0;

				if (!wrpbp_rate_last[i] ||
				    time_after(now, wrpbp_rate_last[i] + HZ)) {
					wrpbp_rate_last[i] = now;
					atomic_set(&wrpbp_rate_cnt[i], 0);
				}
				if (atomic_inc_return(&wrpbp_rate_cnt[i]) >
				    WRPBP_RATE_MAX) {
					wrpbp_vec[i].enabled = false;
					wrpbp_vec[i].mask = 0;
					if (!wrpbp_rate_warned[i]) {
						wrpbp_rate_warned[i] = true;
						pr_warn("wrpbp: slot %d 命中频率超限(%d/s), "
							"已关闭写回, 仍会跳过 store 以免死循环 "
							"地址=%llx\n",
							i, WRPBP_RATE_MAX,
							(unsigned long long)
							wrpbp_slots[i].watch_addr);
					}
				} else {
					this_cpu_inc(wrpbp_busy);
					wrote = wrpbp_apply_vec(i);
					wrpbp_apply_fregs(i);
					this_cpu_dec(wrpbp_busy);
				}
				(void)wrote;
			}

			/* P0-1/P0-2: 命中即 skip，与 enabled / wrote 无关 */
			if (g_wrp_skip_store && !is_compat_task()) {
				unsigned long pc = instruction_pointer(regs);

				if (!wrpbp_skip_last[i] ||
				    time_after(jiffies,
					       wrpbp_skip_last[i] + HZ)) {
					wrpbp_skip_last[i] = jiffies;
					wrpbp_skip_cnt[i] = 0;
				}
				wrpbp_skip_cnt[i]++;

				wrpbp_skip_pc[i] = pc;
				instruction_pointer_set(regs, pc + 4);
				g_wrpbp_skipped++;

				if (wrpbp_skip_cnt[i] > WRPBP_SKIP_MAX &&
				    !wrpbp_skip_warned[i]) {
					wrpbp_skip_warned[i] = true;
					pr_warn("wrpbp: slot %d 跳过率 >%d/s, 地址=%llx\n",
						i, WRPBP_SKIP_MAX,
						(unsigned long long)
						wrpbp_slots[i].watch_addr);
				}
			}
			return;
		}
	}
}

static void wrpbp_clear_slot(int i)
{
	int j;

	for (j = 0; j < 3; j++) {
		if (!wrpbp_slots[i].ev[j])
			continue;
		if (wrpbp_slots[i].wide[j])
			wind_unregister_wide_hw_breakpoint(
				(struct perf_event * __percpu *)wrpbp_slots[i].ev[j]);
		else
			wind_unregister_hw_breakpoint(wrpbp_slots[i].ev[j]);
		wrpbp_slots[i].ev[j] = NULL;
	}
	wrpbp_slots[i].active = false;
	wrpbp_slots[i].ro = false;
}

/* P2-1: 用 TASK_SIZE_MAX 替代硬编码 0x0001000000000000ULL */
static int wrpbp_addr_probe(struct mm_struct *mm, uint64_t addr, u32 len,
			    bool *writable, unsigned long *vstart,
			    unsigned long *vend, unsigned long *vflags)
{
	struct vm_area_struct *vma;

	*writable = false;
	*vstart = *vend = *vflags = 0;

	if (!mm || !len)
    	return 0;
    if (addr < PAGE_SIZE || addr >= (1ULL << 48))
    	return 0;
    if (addr + len < addr)
    	return 0;

	mmap_read_lock(mm);
	vma = wind_find_vma(mm, (unsigned long)addr);
	if (vma && (unsigned long)addr >= vma->vm_start &&
	    (unsigned long)addr + len <= vma->vm_end) {
		*writable = !!(vma->vm_flags & VM_WRITE);
		*vstart = vma->vm_start;
		*vend = vma->vm_end;
		*vflags = vma->vm_flags;
		mmap_read_unlock(mm);
		return 1;
	}
	mmap_read_unlock(mm);
	return 0;
}

/* 调用方持 wrpbp_lock */
static void __wrpbp_remove_locked(void)
{
	int i;

	for (i = 0; i < BP_SLOT_MAX; i++) {
		wrpbp_clear_slot(i);
		memset(&wrpbp_vec[i], 0, sizeof(wrpbp_vec[i]));
		wrpbp_rate_warned[i] = false;
		wrpbp_rate_last[i] = 0;
		atomic_set(&wrpbp_rate_cnt[i], 0);
		wrpbp_skip_pc[i] = 0;
		wrpbp_skip_last[i] = 0;
		wrpbp_skip_cnt[i] = 0;
		wrpbp_skip_warned[i] = false;
	}
	wrpbp_tgid = 0;
	if (wrpbp_task) {
		put_task_struct(wrpbp_task);
		wrpbp_task = NULL;
	}
}

static int wrpbp_set(struct task_struct *task, const WRPBP_POINT_CONFIG *points,
		     uint32_t point_count)
{
	struct mm_struct *mm = NULL;
	int i, ret = 0;

	if (!task || !points || point_count == 0 || point_count > BP_SLOT_MAX)
		return -EINVAL;
	/* P2-2: 不再静默裁剪，明确拒绝 */
	if (point_count > WRPBP_MAX_POINTS) {
		pr_err("wrpbp: 一次最多 %d 个观察点 (arm64 只有 4 个断点寄存器), "
		       "本次请求 %u 个\n", WRPBP_MAX_POINTS, point_count);
		return -E2BIG;
	}

	if (gyro_holds_breakpoints()) {
		pr_err("wrpbp: 陀螺仪已占用硬件断点, 拒绝安装追踪点 (先关陀螺仪自瞄)\n");
		return -EBUSY;
	}

	
	get_task_struct(task);

	mutex_lock(&wrpbp_lock);
	__wrpbp_remove_locked();
	wrpbp_tgid = task->tgid;
	wrpbp_task = task;

	mm = get_task_mm(task);
	if (!mm) {
		ret = -ESRCH;
		goto fail;
	}

	for (i = 0; i < (int)point_count; i++) {
		struct wrpbp_slot *sl = &wrpbp_slots[i];
		u32 hwtype = bp_type_to_hw(points[i].type ? points[i].type
							 : BP_TYPE_WRITE);
		u32 len = points[i].watch_len ? points[i].watch_len : 4;
		u32 off;
		int j, n_ev = 0;

		if (hwtype != HW_BREAKPOINT_W && hwtype != HW_BREAKPOINT_RW) {
			ret = -EINVAL;
			goto fail;
		}
		if (bp_len_to_hw(len) < 0) {
			ret = -EINVAL;
			goto fail;
		}
		{
			bool w = false, mapped;
			unsigned long vs = 0, ve = 0, vf = 0;

			mapped = wrpbp_addr_probe(mm, points[i].watch_addr,
						  WRPBP_VEC_BYTES, &w,
						  &vs, &ve, &vf);
			if (!mapped) {
				pr_err("wrpbp: point %d addr=%llx 在 pid=%d(%s) "
				       "里没有映射, 拒绝安装\n", i,
				       (unsigned long long)points[i].watch_addr,
				       task->tgid, task->comm);
				ret = -EFAULT;
				goto fail;
			}
			if (!w) {
				sl->ro = true;
				pr_warn("wrpbp: point %d addr=%llx 落在只读 VMA "
				       "[%lx-%lx) flags=%lx, 只观察不回写\n", i,
				       (unsigned long long)points[i].watch_addr,
				       vs, ve, vf);
			}
		}

		for (j = 0, off = 0; j < WRPBP_EV_PER_SLOT && off < WRPBP_VEC_BYTES; j++) {
			struct perf_event_attr attr;
			uint64_t addr;
			u32 cur_len = 0;
			void *ev;
			bool wide = false;
			u32 rest = WRPBP_VEC_BYTES - off;

			addr = points[i].watch_addr + off;
			if (rest >= 8 && j == 0 && len >= 8)
				cur_len = 8;
			else if (rest >= 4)
				cur_len = 4;
			else
				break;

			hw_breakpoint_init(&attr);
			attr.bp_addr = addr;
			attr.bp_len = bp_len_to_hw(cur_len);
			attr.bp_type = hwtype;
			/*
			 * 必须排除内核态匹配。hw_breakpoint_init() 只设 type/size,
			 * exclude_kernel 默认是 0, 而 arm64 的数据观察点按 VA 匹配,
			 * 不区分发起访问的异常级 —— 于是 wrpbp_apply_vec() 里用
			 * copy_to_user_nofault() 写回同一 VA 时, 内核态的那次 store
			 * 会再次触发本观察点:
			 *   handler 进 -> wrpbp_busy 已置 -> 直接 return
			 *   -> PC 没推进 -> CPU 重试这条 store -> 再命中 -> 死循环
			 * 异常上下文里中断是关的, 几秒后看门狗重启。
			 * 这就是"WRP 一写 x/y 就卡死重启"的直接原因。
			 */
			attr.exclude_kernel = 1;
			attr.exclude_hv = 1;
			attr.exclude_user = 0;

			ev = wind_register_user_hw_breakpoint(&attr,
							      wrpbp_triggered,
							      NULL, task);
			/*
			 * 有些内核不认 exclude_kernel(返回 -EINVAL)。这时绝不能
			 * 直接拿 exclude_kernel=0 去注册: 内核态写回会再次命中,
			 * 异常上下文里 PC 不推进就是死循环重启。降级为只观察,
			 * 观察点照常记命中, 但永不回写。
			 */
			if (IS_ERR(ev) && PTR_ERR(ev) == -EINVAL &&
			    attr.exclude_kernel) {
				pr_warn("wrpbp: 本内核不接受 exclude_kernel, "
					"降级为只观察(不回写)\n");
				g_wrpbp_observe_only = true;
				attr.exclude_kernel = 0;
				ev = wind_register_user_hw_breakpoint(&attr,
								      wrpbp_triggered,
								      NULL, task);
			}
			if (IS_ERR(ev)) {
				ret = PTR_ERR(ev);
				if (ret == -EOPNOTSUPP)
					pr_err("wrpbp: register_user_hw_breakpoint "
					       "解析不到 (内核未导出该符号)\n");
				else
					pr_err("wrpbp: point %d ev%d 注册失败 %d\n",
					       i, j, ret);
				goto fail;
			}

			sl->ev[j] = ev;
			sl->wide[j] = wide;
			sl->ev_addr[j] = addr;
			sl->ev_len[j] = cur_len;
			n_ev++;
			off += cur_len;
		}

		sl->watch_addr = points[i].watch_addr;
		sl->watch_len = len;
		sl->type = points[i].type ? points[i].type : BP_TYPE_WRITE;
		sl->components = points[i].components ? points[i].components
						      : HWBP_MASK_ALL;
		sl->freg_base = points[i].freg_base;
		sl->freg_mask = points[i].freg_mask;
		sl->active = true;
		wrpbp_head[i] = wrpbp_count[i] = 0;

		pr_info("wrpbp: armed slot=%d addr=%llx len=%u 观察点=%d tgid=%d\n",
		       i, (unsigned long long)sl->watch_addr, len, n_ev,
		       (int)wrpbp_tgid);
	}
	wind_mmput(mm);
	mutex_unlock(&wrpbp_lock);
	return 0;

fail:
	if (mm)
		wind_mmput(mm);
	__wrpbp_remove_locked();
	mutex_unlock(&wrpbp_lock);
	return ret;
}

int wrpbp_set_vec(int32_t point_index, u32 enable, u32 x, u32 y, u32 z, u32 mask)
{
	int i, lo = 0, hi = BP_SLOT_MAX - 1;

	if (point_index >= BP_SLOT_MAX)
		return -EINVAL;
	if (point_index >= 0)
		lo = hi = point_index;

	mutex_lock(&wrpbp_lock);
	for (i = lo; i <= hi; i++) {
		wrpbp_vec[i].enabled = enable != 0;
		wrpbp_vec[i].mask = mask ? mask : HWBP_MASK_ALL;
		wrpbp_vec[i].x = x;
		wrpbp_vec[i].y = y;
		wrpbp_vec[i].z = z;
		wrpbp_rate_warned[i] = false;
		wrpbp_rate_last[i] = 0;
		wrpbp_skip_pc[i] = 0;
		atomic_set(&wrpbp_rate_cnt[i], 0);
	}
	mutex_unlock(&wrpbp_lock);
	return 0;
}

int wrpbp_set_fregs(const WRPBP_FREGS_REQUEST *req)
{
	int i, lo = 0, hi = BP_SLOT_MAX - 1;
	int32_t point_index;
	u32 freg_base, freg_mask, freg_width, fpcr_mask, fpcr_val;
	const u32 *vals;
	const u64 *vals64, *vals64_hi;

	if (!req)
		return -EINVAL;
	point_index = req->point_index;
	freg_base = req->freg_base;
	freg_mask = req->freg_mask;
	freg_width = req->freg_width;
	fpcr_mask = req->fpcr_mask;
	fpcr_val = req->fpcr_val;
	vals = req->freg_val;
	vals64 = req->freg_val64;
	vals64_hi = req->freg_val64_hi;

	if (point_index >= BP_SLOT_MAX)
		return -EINVAL;
	if (point_index >= 0)
		lo = hi = point_index;

	mutex_lock(&wrpbp_lock);
	for (i = lo; i <= hi; i++) {
		u32 k;

		wrpbp_slots[i].freg_base = freg_base;
		wrpbp_vec[i].freg_mask = freg_mask;
		wrpbp_vec[i].freg_width = freg_width;
		wrpbp_vec[i].fpcr_mask = fpcr_mask;
		wrpbp_vec[i].fpcr_val = fpcr_val;
		wrpbp_vec[i].tpidrro_val = req->tpidrro_val;
		wrpbp_vec[i].tpidrro_mask = req->tpidrro_mask;
		for (k = 0; k < CLONEBP_FREG_MAX; ++k) {
			wrpbp_vec[i].freg_val[k] = vals ? vals[k] : 0;
			wrpbp_vec[i].freg_val64[k] = vals64 ? vals64[k] : 0;
			wrpbp_vec[i].freg_val64_hi[k] =
				vals64_hi ? vals64_hi[k] : 0;
		}
	}
	mutex_unlock(&wrpbp_lock);
	return 0;
}

void wrpbp_set_observe_only(bool on)
{
	WRITE_ONCE(g_wrpbp_observe_only, on);
	pr_info("[wrpbp] observe_only=%d\n", on ? 1 : 0);
}

bool wrpbp_is_observe_only(void)
{
	return READ_ONCE(g_wrpbp_observe_only);
}

int wrpbp_get_config(WRPBP_CONFIG *out)
{
	int i;
	u32 active = 0;

	if (!out)
		return -EINVAL;
	mutex_lock(&wrpbp_lock);
	for (i = 0; i < BP_SLOT_MAX; i++)
		if (wrpbp_slots[i].active)
			active++;

	memset(out, 0, sizeof(*out));
	out->active_count = active;
	for (i = 0; i < BP_SLOT_MAX; i++) {
		if (!wrpbp_slots[i].active)
			continue;
		out->watch_addr_lo = (u32)(wrpbp_slots[i].watch_addr & 0xffffffffU);
		out->watch_addr_hi = (u32)(wrpbp_slots[i].watch_addr >> 32);
		break;
	}
	out->skipped = g_wrpbp_skipped;
	out->writes  = g_wrpbp_writes;
	out->fails   = g_wrpbp_fails;
	mutex_unlock(&wrpbp_lock);
	return 0;
}

int wrpbp_get_records(uint32_t point_index, uint32_t start_index,
		      HWBP_RECORD *records, uint32_t capacity, uint32_t *count_out)
{
	u32 n;

	if (point_index >= BP_SLOT_MAX || !records || !count_out)
		return -EINVAL;
	n = bp_rec_read(wrpbp_recs[point_index], sizeof(HWBP_RECORD),
			wrpbp_head[point_index], wrpbp_count[point_index],
			start_index, records, capacity);
	*count_out = n;
	return 0;
}

int wrpbp_clear_records(int32_t point_index)
{
	int i, lo = 0, hi = BP_SLOT_MAX - 1;

	if (point_index >= BP_SLOT_MAX)
		return -EINVAL;
	if (point_index >= 0)
		lo = hi = point_index;

	mutex_lock(&wrpbp_lock);
	for (i = lo; i <= hi; i++) {
		wrpbp_head[i] = 0;
		wrpbp_count[i] = 0;
	}
	mutex_unlock(&wrpbp_lock);
	return 0;
}

int wrpbp_remove(void)
{
	mutex_lock(&wrpbp_lock);
	__wrpbp_remove_locked();
	mutex_unlock(&wrpbp_lock);
	return 0;
}

int wrpbp_set_pid(uint32_t pid_arg, const void __user *ureq)
{
	struct task_struct *task;
	WRPBP_POINT_CONFIG *kpts;
	uint32_t pid = pid_arg;
	uint32_t count;
	const void __user *points;
	int ret;

	if (!ureq)
		return -EINVAL;
	if (copy_from_user(&pid, (const void __user *)ureq, sizeof(pid)))
		return -EFAULT;
	if (copy_from_user(&count, (const void __user *)((uintptr_t)ureq + 4),
			   sizeof(count)))
		return -EFAULT;
	points = (const void __user *)((uintptr_t)ureq + 8);
	if (count == 0 || count > WRPBP_MAX_POINTS)
		return -EINVAL;

	kpts = kcalloc(count, sizeof(*kpts), GFP_KERNEL);
	if (!kpts)
		return -ENOMEM;
	if (copy_from_user(kpts, points, count * sizeof(*kpts))) {
		kfree(kpts);
		return -EFAULT;
	}

	rcu_read_lock();
	task = find_task_by_vpid((pid_t)pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task) {
		kfree(kpts);
		return -ESRCH;
	}

	ret = wrpbp_set(task, kpts, count);
	put_task_struct(task);
	kfree(kpts);
	return ret;
}

int wrpbp_module_init(void)
{
	memset(wrpbp_slots, 0, sizeof(wrpbp_slots));
	memset(wrpbp_vec, 0, sizeof(wrpbp_vec));
	wrpbp_tgid = 0;
	wrpbp_task = NULL;
	return 0;
}

void wrpbp_module_exit(void)
{
	if (READ_ONCE(g_wind_unloading))
		wrpbp_remove();
}