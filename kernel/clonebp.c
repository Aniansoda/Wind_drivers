// SPDX-License-Identifier: GPL-2.0
/*
 * 克隆页断点 (Clone-Page Breakpoint) 实现
 * 同 VA 双物理页切换: 原始页只读不可执行, 影子页用户不可读可执行。
 * 不占用 BRP/WRP 硬件断点寄存器, 不改原始页字节。
 */
#include <linux/module.h>

/* 由 entry.c 定义: 卸载中标志 */
extern bool g_wind_unloading;
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/mmu_context.h>
#include <linux/spinlock.h>
#include <linux/highmem.h>
#include <linux/uaccess.h>
#include <linux/delay.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/pid.h>
#include <linux/pgtable.h>
#include <asm/ptrace.h>	/* user_mode() */
#include <linux/version.h>
#include <asm/pgtable.h>
#include <asm/pgalloc.h>
#include <asm/tlbflush.h>
#include <asm/ptrace.h>
#include <asm/insn.h>
#include <linux/ktime.h>
#include <asm/fpsimd.h>
#include <asm/sysreg.h>
#include "sym.h"   /* wind_kallsyms_lookup_name / wind_fpsimd_preserve_current_state */
#include "memory.h" /* wind_force_kernel_page_rw / wind_flush_kernel_code */
#include "compat.h" /* KH_PTE_PA_MASK / KH_PHYS_TO_PTE */

#include "clonebp.h"

/* 浮点写回总开关, 默认开。insmod wind.ko wind_fp_writeback=0 可整体关掉,
 * 用来区分"崩在浮点写回"还是"崩在别处"。
 * (原定义在 breakpoint.c, 任务②删除断点功能后迁到 clonebp.c)
 */
bool g_wind_fp_writeback = true;
module_param_named(wind_fp_writeback, g_wind_fp_writeback, bool, 0644);
MODULE_PARM_DESC(wind_fp_writeback,
		 "浮点寄存器写回总开关, 0=只用内存改写 (默认 1)");

#if (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
#define cb_kmap(pg)      kmap_atomic(pg)
#define cb_kunmap(pg)    kunmap_atomic(pg)
#else
#define cb_kmap(pg)      kmap_local_page(pg)
#define cb_kunmap(pg)    kunmap_local(pg)
#endif

#define CB_MAX_PAGES_TOTAL  CLONEBP_MAX_PAGES

static DEFINE_MUTEX(g_cb_lock);
static struct clonebp_page g_cb_pages[CB_MAX_PAGES_TOTAL];
static int g_cb_page_cnt;
static atomic64_t g_cb_stat[CLONEBP_ST_MAX];
static bool g_cb_fp_warned;
static bool g_cb_reg_warned;

/* 全局当前挂载的 kprobe 上下文 */
static struct mm_struct *g_cb_mm;
static struct clonebp_point *g_cb_points;
static int g_cb_point_cnt;

/* ---- inline hook el0t_64_sync_handler (NOKPROBE 黑名单绕过) ----
 * kprobe 对该符号返回 -19/-22 (被 NOKPROBE_SYMBOL 拉进黑名单),
 * 只能 patch 函数第一条指令为 b cb_el0_tramp, 在跳板里复刻
 * cb_el0_sync_pre 的异常分发逻辑。 */
static unsigned long cb_el0_addr;      /* el0t_64_sync_handler 地址 */
static u32 cb_el0_orig_insn;           /* 被 patch 的原第一条指令 */
static bool cb_el0_inlined;            /* inline hook 是否已生效 */

static inline void cb_stat_inc(int idx)
{
	if (idx >= 0 && idx < CLONEBP_ST_MAX)
		atomic64_inc(&g_cb_stat[idx]);
}

/* ============================================================
 * 一、页克隆与 PTE 切换
 * ============================================================ */

/* 取目标地址的 pte 指针(需持 mmap_read_lock) */
static pte_t *cb_pte_get(struct mm_struct *mm, unsigned long addr, pmd_t **pmdp_out)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0))
	/* 5 级页表折叠后 p4d_offset 已处理, 这里只做空检查 */
#endif
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return NULL;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return NULL;
	if (pmdp_out)
		*pmdp_out = pmd;
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0))
	/* 6.5+ 的 pte_offset_map 展开成 out-of-line 的 __pte_offset_map,
	 * 该符号不 EXPORT_SYMBOL 给模块 (6.6 / 6.18 modpost 直接报 undefined),
	 * 这里做等价手算: pte 页基址走 arm64 的 pmd_page_vaddr, 再叠页内下标,
	 * 不产生任何外部符号引用, 也就不需要配对的 pte_unmap
	 */
	return (pte_t *)pmd_page_vaddr(*pmd) + pte_index(addr);
#else
	return pte_offset_kernel(pmd, addr);
#endif
}

/* 分配影子页并复制原始内容, 在影子页内写入 BRK */
static struct page *cb_clone_page(struct page *orig, u32 offset, u32 imm, const u8 *patch, u32 patch_len)
{
	struct page *shadow;
	void *dst, *src;

	shadow = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!shadow)
		return NULL;

	dst = cb_kmap(shadow);
	src = cb_kmap(orig);
	memcpy(dst, src, PAGE_SIZE);

	/* 在 shadow 页的目标偏移处写入 BRK #imm (ARM64: 0xD4200000 | imm<<5) */
	if (patch && patch_len) {
		memcpy((u8 *)dst + offset, patch, min_t(u32, patch_len, CLONEBP_PATCH_MAX));
	} else {
		u32 insn = 0xD4200000u | ((imm & 0xFFFF) << 5);
		memcpy((u8 *)dst + offset, &insn, 4);
	}
	cb_kunmap(src);
	cb_kunmap(dst);
	cb_stat_inc(CLONEBP_ST_CLONE_OK);
	return shadow;
}

/*
 * 切换页状态
 *   to_shadow=1: 装上影子页(用户不可读, 可执行), 供 CPU 取指
 *   to_shadow=0: 装回原始页(用户可读, 不可执行), 供用户读取
 * 只改 PTE, 不动 VMA, /proc/self/maps 保持原样。
 */
#define CLONEBP_STATE_ORIG    0
#define CLONEBP_STATE_SHADOW  1
#define CLONEBP_STATE_BAILOUT 2
#define CLONEBP_BAILOUT_MAX   16

/* ---- 时序对抗: 异常路径耗时归一化, 消除「读执行交替」可测量方差 ----
 * 反作弊常对同页做 N 次读/执行交替并统计耗时与方差:
 *   原始页访问 ~ns 级, 每次切页 ~us 级, 均值与方差都显著偏离。
 * BALANCE 把单次异常路径补到固定 target_ns, 方差压平;
 * JITTER 叠加均匀抖动, 让分布伪装成 cache miss 而非恒定异常。
 * bailout_max 同时下调可让检测方连打几十次就读到静默页(放弃 hook 保命)。
 */
#define CB_TM_BALANCE   1
#define CB_TM_JITTER    2
#define CB_TM_PAD_MAX   200000U

struct cb_timing {
	u32 mode;
	u32 target_ns;
	u32 jitter_ns;
	u32 bailout_max;
	atomic64_t cost_ns;
	atomic64_t pad_ns;
	atomic64_t evt_cnt;
};

static struct cb_timing g_cb_tm = {
	.mode = 0,
	.target_ns = 0,
	.jitter_ns = 0,
	.bailout_max = CLONEBP_BAILOUT_MAX,
	.cost_ns = ATOMIC64_INIT(0),
	.pad_ns = ATOMIC64_INIT(0),
	.evt_cnt = ATOMIC64_INIT(0),
};

static u32 cb_tm_seed = 0x9E3779B9U;

static inline u32 cb_tm_rand(void)
{
	cb_tm_seed ^= cb_tm_seed << 13;
	cb_tm_seed ^= cb_tm_seed >> 17;
	cb_tm_seed ^= cb_tm_seed << 5;
	return cb_tm_seed;
}

static inline u64 cb_tm_begin(void)
{
	if (!READ_ONCE(g_cb_tm.mode))
		return 0;
	return ktime_get_mono_fast_ns();
}

static inline void cb_tm_end(u64 t0)
{
	u32 mode = READ_ONCE(g_cb_tm.mode);
	u64 cost, pad = 0;

	if (!mode || !t0)
		return;
	cost = ktime_get_mono_fast_ns() - t0;
	atomic64_add(cost, &g_cb_tm.cost_ns);
	atomic64_inc(&g_cb_tm.evt_cnt);
	if (mode & CB_TM_BALANCE) {
		u64 target = READ_ONCE(g_cb_tm.target_ns);

		if (target > cost)
			pad = target - cost;
	}
	if (mode & CB_TM_JITTER) {
		u32 span = READ_ONCE(g_cb_tm.jitter_ns);

		if (span)
			pad += cb_tm_rand() % span;
	}
	if (pad) {
		if (pad > CB_TM_PAD_MAX)
			pad = CB_TM_PAD_MAX;
		ndelay((unsigned long)pad);
		atomic64_add(pad, &g_cb_tm.pad_ns);
	}
}


/* 同页自读会让「切原页->重试读->取指 UXN 切影子->重试读」形成无限异常环,
 * 参考态实测会拖垮内核。这里按页计数, 超阈值就放宽成可读可执行的原始页,
 * hook 失效但系统存活。 */
static atomic_t cb_bailout_cnt[CLONEBP_MAX_PAGES];
static void cb_flush_va_local(unsigned long va)
{
	dsb(ishst);
	__tlbi(vaae1is, va >> PAGE_SHIFT);
	dsb(ish);
	isb();
}
static void flush_tlb_page_range_local(struct mm_struct *mm, unsigned long va);
static int cb_page_index(struct clonebp_page *cp);
static int cb_try_bailout(struct clonebp_page *cp);
static void cb_page_release(struct clonebp_page *cp);

/* ============================================================
 * 页可切换性检查 (对齐 paradise 的 [ptebp] 前置条件)
 *
 * paradise 的降级分支把约束讲得很清楚:
 *   [ptebp] contiguous PTE unfolding unavailable; such pages will be rejected
 *   [ptebp] mte_sync_tags unavailable; using direct-map cache sync
 *
 * arm64 会把 16 个相邻 PTE 折叠成一项存 (contiguous PTE)。折叠状态下改其中
 * 一个, 实际写的是整组共用的那一项, 相邻 15 个页跟着一起变 —— 直接写坏别人的
 * 内存。所以我们只接受「能唯一定位到单页」的情形, 定位不了就拒绝这个页,
 * 不做半残处理。
 *
 * 同样拒绝大页: 一个大 folio 映射到多条 PTE 时, mk_pte(single_page) 只能
 * 表示其中一页, 换页后原 folio 的其余部分语义就变了。
 * ============================================================ */
/* 前置条件: 调用方必须已持有 mmap_lock (或处于异常/kprobe 上下文)。
 * 这个函数内部不再取任何锁 —— 它同时被"持有读锁的 ioctl"和
 * "持有写锁的 mprotect 钩子"调用, 一旦自己再 down_read 就是递归取锁。 */
static bool cb_page_switchable(struct mm_struct *mm, struct clonebp_page *cp,
			       const char **why)
{
	struct page *page;

	if (!mm || !cp || !cp->orig_page[0] || !cp->orig_pte) {
		*why = "no-orig-page";
		return false;
	}
	page = cp->orig_page[0];

	/* 大页 / 复合页: 单条 PTE 表示不了 */
	if (PageCompound(page)) {
		*why = "compound-page";
		return false;
	}
	*why = NULL;
	return true;
}

/* 真正的换页。
 * 绝对不能在内部取 mmap_lock:
 *   - do_mem_abort / brk_handler 是异常入口, down_read 会睡眠 -> BUG
 *   - do_mprotect_pkey 进入前已持有 mmap_lock 写锁, 再读锁 = 直接死锁
 *   - access_remote_vm 的调用方已持有读锁, 递归读遇到排队写者同样死锁
 * 这几种情况的表现都是"克隆页一初始化就卡死, 然后看门狗重启"。 */
static int cb_switch_page_raw(struct mm_struct *mm, struct clonebp_page *cp,
			      int to_shadow)
{
	pte_t *ptep;
	pte_t pte, cur;
	unsigned long flags;
	const char *why = NULL;

	if (!mm || !cp || !cp->inited)
		return -EINVAL;
	if (atomic_read(&cp->state) == to_shadow)
		return 0;

	if (!cb_page_switchable(mm, cp, &why)) {
		cb_stat_inc(CLONEBP_ST_CLONE_FAIL);
		if (why && printk_ratelimit())
			pr_warn("clonebp: 页 %llx 不可切换 (%s), 已拒绝\n",
				(unsigned long long)cp->user_va, why);
		return -EOPNOTSUPP;
	}
	if (to_shadow == CLONEBP_STATE_SHADOW && !cp->shadow_page) {
		if (printk_ratelimit())
			pr_warn("clonebp: 页 %llx 没有影子页, 拒绝切到 SHADOW\n",
				(unsigned long long)cp->user_va);
		return -ENODEV;
	}

	ptep = cb_pte_get(mm, cp->user_va, NULL);
	if (!ptep) {
		if (printk_ratelimit())
			pr_warn("clonebp: 页 %llx pte_get NULL, 拒绝切换\n",
				(unsigned long long)cp->user_va);
		return -EFAULT;
	}

	/* 折叠 PTE (contiguous) 状态下改一项会连带改掉相邻 15 页,
	 * 只读检查不写, 命中就拒绝这页。 */
	cur = READ_ONCE(*ptep);
	if (pte_cont(cur)) {
		cb_stat_inc(CLONEBP_ST_CLONE_FAIL);
		if (printk_ratelimit())
			pr_warn("clonebp: 页 %llx 是折叠 PTE, 拒绝切换\n",
				(unsigned long long)cp->user_va);
		return -EOPNOTSUPP;
	}

	local_irq_save(flags);
	/*
	 * 只替换页帧，属性整体沿用安装时抓到的原始 PTE。
	 * 旧代码 mk_pte(page, __pgprot(PTE_PXN)) 只把 prot 或进物理地址，
	 * 不会补 TYPE_PAGE/VALID/AF/NG/SH/AttrIndx，写进去是无效表项；
	 * 而且 arm64 没有"EL0 可执行但不可读"的编码，去掉 PTE_USER 后
	 * 取指同样 fault，只能靠 bailout 兜底。
	 * 也不能拿"当前 PTE"当属性来源：ORIG 态带着 UXN，从 ORIG 切回
	 * SHADOW 会把 UXN 继承过去，影子页变不可执行 -> IABT 死循环。
	 */
	{
		pteval_t attr = cp->orig_pte & ~(pteval_t)KH_PTE_PA_MASK;

		if (to_shadow == CLONEBP_STATE_SHADOW) {
			/* 影子页: 可执行、只读(写走 DABT 切回原页) */
			pte = __pte(attr | PTE_AF | PTE_RDONLY |
				    KH_PHYS_TO_PTE(page_to_phys(cp->shadow_page)));
		} else if (to_shadow == CLONEBP_STATE_BAILOUT) {
			/* 兜底: 原页可读可执行(去 UXN), 打破异常环 */
			pte = __pte((attr & ~(pteval_t)PTE_UXN) | PTE_AF |
				    KH_PHYS_TO_PTE(page_to_phys(cp->orig_page[0])));
		} else {
			/* 原页: 用户可读, 不可执行 -> 取指 IABT 切回影子页 */
			pte = __pte(attr | PTE_AF | PTE_UXN |
				    KH_PHYS_TO_PTE(page_to_phys(cp->orig_page[0])));
		}
	}
	WRITE_ONCE(*ptep, pte);
	local_irq_restore(flags);

	atomic_set(&cp->state, to_shadow);
	/* 这里绝对不能清 cb_bailout_cnt。计数只在 cb_try_bailout 里按时间窗衰减。 */
	flush_tlb_page_range_local(mm, cp->user_va);
	/* per-VA 刷依赖 mm_cpumask 命中, 漏刷时 CPU 仍命中旧映射:
	 * 异常路径(retry 同一指令)会反复进 IABT, 最后只能 bailout。
	 * 全刷不睡, 异常上下文也能用。 */
	if (mm == current->mm)
		local_flush_tlb_all();
	cb_stat_inc(CLONEBP_ST_TLB_FLUSH);
	return 0;
}

/* ioctl / proc 路径用: 那里没持有 mmap_lock, 自己取一次再调 raw。 */
static int cb_switch_page(struct mm_struct *mm, struct clonebp_page *cp, int to_shadow)
{
	int ret;

	if (!mm || !cp || !cp->inited)
		return -EINVAL;
	if (atomic_read(&cp->state) == to_shadow)
		return 0;

	mmap_read_lock(mm);
	ret = cb_switch_page_raw(mm, cp, to_shadow);
	mmap_read_unlock(mm);
	/* per-VA 刷会因 mm_cpumask 命中判断漏刷, 切完页再全刷一次本 CPU,
	 * 否则用户态继续从 TLB 命中旧映射(装完不生效/卸完还执行影子页)。 */
	if (!ret && mm == current->mm)
		local_flush_tlb_all();
	return ret;
}

/* ============================================================
 * 二、异常接管: 执行/读取双向切页 + BRK 命中改写
 * ============================================================ */

/* per-CPU 局部刷: 只冲刷本 CPU 上该 VA 的 TLB, 避免全局 shootdown 带来的
 * 「读执行交替耗时」膨胀(参考态 §读执行耗时 检测点)。 */
static void flush_tlb_page_range_local(struct mm_struct *mm, unsigned long va)
{
	int cpu;

	if (!mm)
		return;
	preempt_disable();
	cpu = smp_processor_id();
	if (mm_cpumask(mm) && cpumask_test_cpu(cpu, mm_cpumask(mm)))
		cb_flush_va_local(va);
	preempt_enable();
}

/*
 * 恢复安装前的原始 PTE。
 * 注意不能复用 "切到 ORIG 态"：ORIG 态刻意带 UXN，只用于"执行 -> IABT
 * -> 切影子页"的过渡。卸载/回滚/fork 暂停时必须写回原 PTE，否则目标页
 * 永久不可执行，下一次调用就 SIGSEGV。
 */
extern char g_wind_diag_cb[192];

static int cb_restore_pte(struct mm_struct *mm, struct clonebp_page *cp)
{
	pte_t *ptep;
	unsigned long flags;
	pteval_t old, after;

	if (!mm || !cp || !cp->inited || !cp->orig_pte) {
		snprintf(g_wind_diag_cb, sizeof(g_wind_diag_cb),
			 "rr=-EINVAL mm=%px cp=%px inited=%d orig=%llx",
			 mm, cp, cp ? cp->inited : -1,
			 cp ? (unsigned long long)cp->orig_pte : 0ULL);
		return -EINVAL;
	}
	ptep = cb_pte_get(mm, cp->user_va, NULL);
	if (!ptep) {
		snprintf(g_wind_diag_cb, sizeof(g_wind_diag_cb),
			 "rr=-EFAULT va=%llx pte_get NULL",
			 (unsigned long long)cp->user_va);
		return -EFAULT;
	}
	old = pte_val(READ_ONCE(*ptep));
	local_irq_save(flags);
	WRITE_ONCE(*ptep, __pte(cp->orig_pte));
	local_irq_restore(flags);
	atomic_set(&cp->state, CLONEBP_STATE_ORIG);
	/*
	 * 进程上下文的卸载路径: 先按 VA 刷, 再对整个 TLB 来一次。
	 * 单靠 mm_cpumask 判断的 per-VA 刷在"mm 不是 current->mm"或
	 * mm_cpumask 没及时更新时会漏刷, 表现为: 页表已经改回原页,
	 * 但用户态仍从 TLB 命中读到影子页(BRK), 一执行就 SIGTRAP。
	 * 卸载是低频操作, 全刷的代价可以接受。
	 */
	flush_tlb_page_range_local(mm, cp->user_va);
	if (mm == current->mm)
		local_flush_tlb_all();
	after = pte_val(READ_ONCE(*ptep));
	snprintf(g_wind_diag_cb, sizeof(g_wind_diag_cb),
		 "rr=0 va=%llx cur=%llx orig=%llx after=%llx match=%d",
		 (unsigned long long)cp->user_va,
		 (unsigned long long)old,
		 (unsigned long long)cp->orig_pte,
		 (unsigned long long)after,
		 after == cp->orig_pte);
	return 0;
}

static int cb_page_index(struct clonebp_page *cp)
{
	if (!cp)
		return -1;
	if (cp < g_cb_pages || cp >= g_cb_pages + CLONEBP_MAX_PAGES)
		return -1;
	return (int)(cp - g_cb_pages);
}

/* 返回 1 表示已进入兜底态, 调用方直接放行异常返回 */
/* 每页上一次异常的时刻, 用来做计数衰减窗口。
 * 一秒钟没再出异常就把计数归零, 避免长时间运行后偶发交替把页误判成异常环。 */
static unsigned long cb_bailout_last[CLONEBP_MAX_PAGES];

static int cb_try_bailout(struct clonebp_page *cp)
{
	int idx = cb_page_index(cp);
	unsigned long now;

	if (idx < 0)
		return 0;

	now = jiffies;
	if (!cb_bailout_last[idx] || time_after(now, cb_bailout_last[idx] + HZ)) {
		atomic_set(&cb_bailout_cnt[idx], 0);
		cb_bailout_last[idx] = now;
	}

	if (atomic_inc_return(&cb_bailout_cnt[idx]) < (int)g_cb_tm.bailout_max)
		return 0;
	cb_switch_page_raw(g_cb_mm, cp, CLONEBP_STATE_BAILOUT);
	cb_stat_inc(CLONEBP_ST_BRK_HIT);
	pr_warn("[clonebp] va=%lx 自读异常环, 已放宽为可读可执行\n",
		(unsigned long)cp->user_va);
	return 1;
}

/* 按页基址查页 */
static struct clonebp_page *cb_find_page(uint64_t page_base)
{
	int i;

	for (i = 0; i < g_cb_page_cnt; ++i) {
		if (g_cb_pages[i].inited && g_cb_pages[i].va_page == page_base)
			return &g_cb_pages[i];
	}
	return NULL;
}

/* ESR 判定 */
static inline int cb_esr_is_iabt(unsigned int esr)
{
	return ((esr >> 26) & 0x3F) == 0x21 || ((esr >> 26) & 0x3F) == 0x20;
}
static inline int cb_esr_is_dabt(unsigned int esr)
{
	unsigned int ec = (esr >> 26) & 0x3F;

	return ec == 0x24 || ec == 0x25;
}
static inline int cb_esr_is_brk(unsigned int esr)
{
	return ((esr >> 26) & 0x3F) == 0x3C;
}

/* do_mem_abort pre_handler: 双向切页后放行异常返回, 由 CPU 重试 */
static int cb_mem_abort_do(unsigned long far, unsigned int esr)
{
	unsigned long addr = far;   /* far 由 el0t_64_sync_handler 侧 read_sysreg 传入 */
	struct clonebp_page *cp;

	if (!g_cb_mm || g_cb_point_cnt == 0)
		return 0;

	cp = cb_find_page(addr & PAGE_MASK);
	if (!cp && !(cb_esr_is_iabt(esr) || cb_esr_is_dabt(esr)))
		return 0;

	if (cb_esr_is_iabt(esr)) {
		/* CPU 取指命中原始页(UXN) -> 换影子页 -> 重试取指 */
		if (cp) {
			if (atomic_read(&cp->state) == CLONEBP_STATE_BAILOUT)
				return 0;
			/* 已在 SHADOW 还取指失败: 再切一次只会原地打转 */
			if (atomic_read(&cp->state) == CLONEBP_STATE_SHADOW) {
				cb_switch_page_raw(g_cb_mm, cp,
						   CLONEBP_STATE_BAILOUT);
				return 1;
			}
			if (cb_try_bailout(cp))
				return 1;
			if (cb_switch_page_raw(g_cb_mm, cp, CLONEBP_STATE_SHADOW) < 0) {
				if (printk_ratelimit())
					pr_warn("[clonebp] IABT 切影子页失败 va=%llx state=%d\n",
						(unsigned long long)cp->user_va,
						atomic_read(&cp->state));
				return 0;   /* 切页失败: 放行, 避免 IABT 死循环 */
			}
			cb_stat_inc(CLONEBP_ST_IFAULT_IN);
			return 1;
		}
		return 0;
	}
	if (cb_esr_is_dabt(esr)) {
		/* 用户读取命中影子页(无 USER 位) -> 换回原始页 -> 重试访问 */
		if (cp && atomic_read(&cp->state) == CLONEBP_STATE_SHADOW) {
			if (cb_try_bailout(cp))
				return 1;
			if (cb_switch_page_raw(g_cb_mm, cp, CLONEBP_STATE_ORIG) < 0) {
				if (printk_ratelimit())
					pr_warn("[clonebp] DABT 切原始页失败 va=%llx state=%d\n",
						(unsigned long long)cp->user_va,
						atomic_read(&cp->state));
				return 0;   /* 切页失败: 放行, 避免 DABT 死循环 */
			}
			cb_stat_inc(CLONEBP_ST_DFAULT_IN);
			return 1;
		}
		return 0;
	}
	return 0;
}

/* do_el0_brk64 pre_handler: 影子页 BRK 命中 -> 记录/改写 -> 跳过 SIGTRAP */
static int cb_brk_do(struct pt_regs *regs)
{
	struct clonebp_point *pt;
	uint64_t pc = regs->pc;
	u32 insn = 0;
	u32 imm;
	int i;

	if (!g_cb_point_cnt || !g_cb_mm)
		return 0;
	/* 只处理被绑定进程，别把别人的 BRK 也改写掉 */
	if (current->mm != g_cb_mm)
		return 0;

	/*
	 * pc 是 EL0 地址。copy_from_kernel_nofault() 走 __get_kernel_nofault()
	 * 的 ldr，arm64 开 PAN 时 EL1 读 EL0 页会 fault，extable 返回 -EFAULT，
	 * BRK 点全部静默失效。必须走 uaccess 版本。
	 */
	if (wind_copy_from_user_nofault(&insn, (const void __user *)pc,
					sizeof(insn)))
		return 0;
	if ((insn & 0xFFE0001Fu) != 0xD4200000u)
		return 0;

	imm = (insn >> 5) & 0xFFFF;
	for (i = 0; i < g_cb_point_cnt; ++i) {
		pt = &g_cb_points[i];
		if (!pt->active || pt->imm != imm)
			continue;
		if (pt->user_addr != pc)
			continue;

		pt->trigger_pc = pc;
		pt->hit_addr = pc & PAGE_MASK;
		pt->hits++;
		pt->last_jiffies = jiffies;
		cb_stat_inc(CLONEBP_ST_BRK_HIT);

		if (pt->mode == CLONEBP_MODE_REWRITE) {
			int k;
			bool fp_dirty = false;

			for (k = 0; k < CLONEBP_REG_MAX; ++k) {
				int rn;

				if (!(pt->reg_mask & (1u << k)))
					continue;
				rn = (int)pt->reg_base + k;
				/* 只放行 x0..x28。
				 * x29 = 帧指针, x30 = 返回地址, sp = x31:
				 * 写这三个里的任何一个, 用户态返回到垃圾地址,
				 * 表现就是"断点一开程序异常退出"。 */
				if (rn >= 0 && rn <= 28)
					regs->regs[rn] = pt->reg_val[k];
				else if (rn <= 30 && !g_cb_reg_warned) {
					g_cb_reg_warned = true;
					pr_warn("[clonebp] 拒绝写 x%d: 只允许 x0..x28\n", rn);
				}
			}

			/* 浮点: arm64 的 S<n> 就是 V<n> 的低 32 位。
			 * pt_regs 没有 FPSIMD 现场, 只能改 thread.uw.fpsimd_state,
			 * 再置 TIF_FOREIGN_FPSTATE 让返回用户态时按内存重载。
			 * 只改内存不置标志 = 改了一份没人读的副本,
			 * 表现就是"断点命中了但弹道没变"。 */
			if (pt->freg_mask && g_wind_fp_writeback) {
				unsigned long fl;
				bool ok = true;

				/* 先关抢占: fpsimd_preserve_current_state 里有
				 * WARN_ON(preemptible()), Android 默认 panic_on_warn,
				 * 触发一次就是直接重启。
				 */
				preempt_disable();
				/* 硬件里还是活值才需要落盘; 已经是 FOREIGN 说明内存就是准的 */
				if (!test_thread_flag(TIF_FOREIGN_FPSTATE))
					ok = wind_fpsimd_preserve_current_state();

				if (ok) {
					local_irq_save(fl);
					for (k = 0; k < CLONEBP_FREG_MAX; ++k) {
						int rn;
						u64 *v64;

						if (!(pt->freg_mask & (1u << k)))
							continue;
						rn = (int)pt->freg_base + k;
						if (rn < 0 || rn > 31)
							continue;
						v64 = (u64 *)&current->thread.uw.fpsimd_state.vregs[rn];
						switch (pt->freg_width) {
						case FREG_WIDTH_Q:
							/* Q<n>: 128 位, 低 64 在前 */
							v64[1] = pt->freg_val64_hi[k];
							fallthrough;
						case FREG_WIDTH_D:
							/* D<n>: 全 64 位 */
							v64[0] = pt->freg_val64[k];
							break;
						case FREG_WIDTH_S:
						default:
							/* S<n>: 低 32 位, 高 32 位不动 */
							((u32 *)v64)[0] = pt->freg_val[k];
							break;
						}
						fp_dirty = true;
					}
					if (fp_dirty)
						set_thread_flag(TIF_FOREIGN_FPSTATE);
					local_irq_restore(fl);
				} else if (!g_cb_fp_warned) {
					g_cb_fp_warned = true;
					printk(KERN_ERR "clonebp: 解析不到 fpsimd_preserve_current_state, "
					       "浮点写回不会生效 (freg_mask=0x%x)\n",
					       pt->freg_mask);
				}
				preempt_enable();
			}

			/* FPCR 隐蔽通道: 只动浮点计算行为(舍入/异常掩码), 不碰坐标值 */
			if (pt->fpcr_mask && g_wind_fp_writeback) {
				unsigned long fl;
				bool ok = true;

				preempt_disable();
				if (!test_thread_flag(TIF_FOREIGN_FPSTATE))
					ok = wind_fpsimd_preserve_current_state();
				if (ok) {
					local_irq_save(fl);
					current->thread.uw.fpsimd_state.fpcr =
						(current->thread.uw.fpsimd_state.fpcr &
						 ~pt->fpcr_mask) |
						(pt->fpcr_val & pt->fpcr_mask);
					set_thread_flag(TIF_FOREIGN_FPSTATE);
					local_irq_restore(fl);
				}
				preempt_enable();
			}

			/* TPIDRRO_EL0 隐蔽通道: 只读 TLS, 不碰 Bionic 的 TPIDR_EL0。
			 * 立即写硬件 + 落盘 thread.uw.tp2_value, 保证后续调度一致。 */
			if (pt->tpidrro_mask) {
				u64 old = read_sysreg(tpidrro_el0);
				u64 newv = (old & ~pt->tpidrro_mask) |
					   (pt->tpidrro_val & pt->tpidrro_mask);

				write_sysreg(newv, tpidrro_el0);
				current->thread.uw.tp2_value = newv;
			}
		}
		if (pt->flags & CLONEBP_F_ONESHOT)
			pt->active = 0;

		regs->pc = pc + 4;   /* 跳过 BRK, 继续后续指令 */
		return 1;            /* 拦截原 handler, 不产生 SIGTRAP */
	}
	return 0;
}

/* el0t_64_sync_handler 的 kprobe 无关核心 (供 inline hook 跳板调用)。
 * uregs = el0t_64_sync_handler 第一个参数 (用户现场 pt_regs)。
 * 返回 0=放行(照常走原函数), 非0=跳过(直接异常返回)。
 * 必须非 static + noinline: 跳板里用 bl 引用它, 需要稳定的全局符号。 */
noinline int cb_el0_sync_core(struct pt_regs *uregs)
{
	unsigned long esr, far;

	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!uregs || !user_mode(uregs))
		return 0;

	esr = read_sysreg(esr_el1);

	if (cb_esr_is_iabt(esr) || cb_esr_is_dabt(esr)) {
		far = read_sysreg(far_el1);
		return cb_mem_abort_do(far, (unsigned int)esr);
	}
	if (cb_esr_is_brk(esr))
		return cb_brk_do(uregs);
	return 0;
}

/* inline hook 跳板。patch el0t_64_sync_handler 第一条指令为
 * b cb_el0_tramp (imm26)。跳板布局 (32 字节, 每条 4 字节):
 * 跳板内绝不动 sp: GKI 开了 CONFIG_SHADOW_CALL_STACK, 被调 C 函数
 * 序言会用 x18 与 sp 交叉校验; 若在 bl 前 push sp 而不动 x18, 校验
 * 必失败 -> panic -> 立刻重启。故用 x19/x20 暂存, 向量桩 el0t_64_sync
 * 在 bl 之后只做 kernel_exit, x19/x20 由 pt_regs 恢复, 可安全占用。
 *   +0x00 mov x19, x0              暂存 uregs
 *   +0x04 mov x20, x30             暂存返回地址
 *   +0x08 bl  cb_el0_sync_core     w0 = ret (链接器填模块内偏移)
 *   +0x0c cbnz w0, 2f              ret!=0 -> 跳过 (跳到 +0x20)
 *   +0x10 mov x0, x19              放行: 恢复 uregs
 *   +0x14 mov x30, x20             放行: 恢复返回地址
 *   +0x18 <原指令>                 槽位A (tramp[6], 运行时填)
 *   +0x1c b  <addr+4>              槽位B (tramp[7], 运行时填)
 *   +0x20 2: mov x0, x19           跳过: 恢复 uregs
 *   +0x24 mov x30, x20             跳过: 恢复返回地址
 *   +0x28 ret                      直接异常返回
 */
asm(
	".pushsection .text\n"
	".global cb_el0_tramp\n"
	".align 4\n"
	"cb_el0_tramp:\n"
	"mov x19, x0\n"
	"mov x20, x30\n"
	"bl cb_el0_sync_core\n"
	"cbnz w0, 2f\n"
	"mov x0, x19\n"
	"mov x30, x20\n"
	".word 0x00000000\n"
	".word 0x14000000\n"
	"2:\n"
	"mov x0, x19\n"
	"mov x30, x20\n"
	"ret\n"
	".popsection\n"
);
extern void cb_el0_tramp(void);

/* b imm26 编码。target/insn_addr 为绝对虚拟地址, 超出 ±128MB 返回 false。 */
static inline bool cb_b_imm26(unsigned long target, unsigned long insn_addr,
			      u32 *out)
{
	long off = (long)(target - insn_addr);

	if (off & 3)
		return false;
	off >>= 2;
	if (off < -(1L << 25) || off > ((1L << 25) - 1))
		return false;
	*out = 0x14000000u | ((u32)off & 0x03FFFFFF);
	return true;
}

/* 装入 inline hook: patch el0t_64_sync_handler 首指令跳进跳板。 */
static int cb_el0_inline_install(void)
{
	unsigned long addr, after;
	u32 orig, bjmp, bentry;
	u32 *tramp = (u32 *)cb_el0_tramp;
	int r;

	if (cb_el0_inlined)
		return 0;

	addr = wind_kallsyms_lookup_name("el0t_64_sync_handler");
	if (!addr) {
		pr_err("[clonebp] kallsyms 查不到 el0t_64_sync_handler\n");
		return -ENOENT;
	}

	if (copy_from_kernel_nofault(&orig, (void *)addr, sizeof(orig))) {
		pr_err("[clonebp] 读 el0t_64_sync_handler 首指令失败\n");
		return -EFAULT;
	}

	after = addr + 4;
	if (!cb_b_imm26(after, (unsigned long)&tramp[7], &bjmp)) {
		pr_err("[clonebp] 跳板 -> 原函数+4 超出 ±128MB\n");
		return -ERANGE;
	}
	if (!cb_b_imm26((unsigned long)cb_el0_tramp, addr, &bentry)) {
		pr_err("[clonebp] 原函数 -> 跳板 超出 ±128MB\n");
		return -ERANGE;
	}

	/* 先写跳板槽位 (模块 .text), 走可写别名路径 */
	{
		u32 slots[2] = { orig, bjmp };   /* 槽位A + 槽位B */

		r = wind_patch_kernel_text((unsigned long)&tramp[6],
					   slots, sizeof(slots));
		if (r)
			return r;
	}

	/* 再 patch 原函数第一条指令 (内核镜像 .text), 走可写别名路径 */
	cb_el0_orig_insn = orig;
	cb_el0_addr = addr;
	r = wind_patch_kernel_text(addr, &bentry, sizeof(bentry));
	if (r)
		return r;

	cb_el0_inlined = true;
	pr_err("[clonebp] inline hook ok: el0t=%lx orig=%08x bentry=%08x tramp=%lx\n",
		addr, orig, bentry, (unsigned long)cb_el0_tramp);
	return 0;
}

/* 卸载 inline hook: 恢复原函数第一条指令。 */
static void cb_el0_inline_uninstall(void)
{
	if (!cb_el0_inlined)
		return;
	if (cb_el0_addr && cb_el0_orig_insn)
		wind_patch_kernel_text(cb_el0_addr, &cb_el0_orig_insn,
				       sizeof(cb_el0_orig_insn));
	cb_el0_inlined = false;
	cb_el0_addr = 0;
}

/* el0t_64_sync_handler(struct pt_regs *regs) pre_handler。
 * 这是 EL0 同步异常总入口, x0 = 内核入口现场(pt_regs 指针, kernel_entry
 * 已把用户 x0..x30 保存其中)。kprobe 单 hook 覆盖 IABT/DABT/BRK 三类:
 *   - do_mem_abort 被 NOKPROBE 保护无法 kprobe, 但 el0t_64_sync_handler
 *     是它的上游(读 esr_el1 后分发到 do_mem_abort), 在此拦截等价于拦截
 *     do_mem_abort 的 IABT/DABT 分支。
 *   - do_el0_brk64 在真机 6.6 不存在, 但 BRK 异常同样走 el0t_64_sync_handler,
 *     按 ESR.EC=0x3C 拦截等价于拦截 do_el0_brk64。
 *
 * far/esr 不能从 regs->regs[0]/regs->regs[1] 拿(那俩是用户 x0/x1), 必须
 * read_sysreg(far_el1/esr_el1) —— pre_handler 在函数第一条指令前执行,
 * 此时 esr_el1/far_el1 仍是异常时的值。
 *
 * 用户现场 = regs->regs[0](x0 指向的 pt_regs), 其 regs->pc 是用户 ELR,
 * regs->regs[] 是用户寄存器。 */
static int cb_el0_sync_pre(struct kprobe *kpr, struct pt_regs *regs)
{
	unsigned long esr, far;
	struct pt_regs *uregs;
	int ret;

	if (READ_ONCE(g_wind_unloading))
		return 0;

	(void)kpr;
	uregs = (struct pt_regs *)regs->regs[0];   /* x0 = 用户现场 */
	if (!uregs || !user_mode(uregs))
		return 0;

	esr = read_sysreg(esr_el1);

	if (cb_esr_is_iabt(esr) || cb_esr_is_dabt(esr)) {
		far = read_sysreg(far_el1);
		ret = cb_mem_abort_do(far, (unsigned int)esr);
		if (ret) {
			/* 让 el0t_64_sync_handler 直接返回: kernel_exit 异常
			 * 返回后 CPU 用新页表重试那条指令。不改 pc 会拿同一组
			 * far/esr 再处理一遍 -> 切页/报错无限循环 -> 卡死重启。 */
			regs->pc = regs->regs[30];
		}
		return ret;
	}
	if (cb_esr_is_brk(esr)) {
		ret = cb_brk_do(uregs);
		if (ret) {
			/* 用户 PC 已由 cb_brk_do 推进到 BRK 之后; 再把
			 * el0t_64_sync_handler 自己跳过, 否则 BRK 按 SIGTRAP
			 * 处理进程被杀。 */
			regs->pc = regs->regs[30];
		}
		return ret;
	}
	return 0;
}

/* mprotect 会按 VMA 重建 PTE。若此刻挂的是影子页, 新 PTE 会保留影子 PFN
 * 并把权限改成用户可读 -> 影子页里的补丁字节被直接读出来。
 * 在权限重建前把落在范围内的点先切回原始页。 */
static int cb_mprotect_pre(struct kprobe *kpr, struct pt_regs *regs)
{
	unsigned long start = regs->regs[0];
	unsigned long len   = regs->regs[1];
	unsigned long va;
	struct clonebp_page *cp;

	(void)kpr;
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!g_cb_mm || !g_cb_point_cnt || !start || !len)
		return 0;
	for (va = start & PAGE_MASK; va < start + len; va += PAGE_SIZE) {
		cp = cb_find_page(va);
		if (!cp || !cp->inited)
			continue;
		if (atomic_read(&cp->state) == CLONEBP_STATE_SHADOW)
			cb_restore_pte(g_cb_mm, cp);
	}
	return 0;
}

/* ============================================================
 * 外部读一致性: access_remote_vm
 *
 * paradise 的对应能力:
 *   [paradise] shadow: access_remote_vm hook failed: %d (GUP reads will see shadow)
 *   [paradise] shadow: pin_user_pages_remote parked %d page(s) addr=%lx
 *   [paradise] shadow: follow_page_pte hook failed: %d
 *
 * 只换 PTE 是不够的。process_vm_readv、/proc/pid/mem、任何走 access_remote_vm
 * 的读取拿到的都是内核那边的页, 不是当前 PTE 指向的页。影子页生效期间它们看到
 * 原始页, 一比对就露馅。
 *
 * 做法: 在 access_remote_vm 返回后, 把结果缓冲里落在影子页区间的部分用影子页
 * 内容覆盖。PTE 无论处在哪个状态, 外部读都统一看到影子页 (即"已生效"的代码)。
 * ============================================================ */
static void cb_fixup_remote_read(unsigned long addr, void *buf, int len)
{
	unsigned long off = 0;

	if (!buf || len <= 0)
		return;

	while (off < (unsigned long)len) {
		unsigned long va = addr + off;
		unsigned long page_base = va & PAGE_MASK;
		unsigned long in_page = va - page_base;
		unsigned long n = PAGE_SIZE - in_page;
		struct clonebp_page *cp;

		if (n > (unsigned long)len - off)
			n = (unsigned long)len - off;

		cp = cb_find_page(page_base);
		if (cp && cp->inited && cp->shadow_page) {
			/* 必须走 cb_kmap: kmap_local_page 是 5.11 才有的,
			 * 5.4/5.10 要退到 kmap_atomic。文件顶部已有这对宏。 */
			char *src = cb_kmap(cp->shadow_page);

			if (src) {
				memcpy((char *)buf + off, src + in_page, n);
				cb_kunmap(src);
				cb_stat_inc(CLONEBP_ST_CLONE_OK);
			}
		}
		off += n;
	}
}

/*
 * access_remote_vm(mm, addr, buf, len, gup_flags)
 *   x0=mm  x1=addr  x2=buf  x3=len
 * post_handler 在"被探测指令执行后"就跑，读还没发生，补进去的数据随后
 * 会被真正的读覆盖；返回时寄存器也早已不是入参。必须用 kretprobe，
 * 在 entry_handler 里存参数，返回后再补影子页内容。
 */
struct cb_remote_args {
	unsigned long addr;
	void *buf;
	int len;
};

static int cb_remote_vm_entry(struct kretprobe_instance *ri,
			      struct pt_regs *regs)
{
	struct cb_remote_args *a = (struct cb_remote_args *)ri->data;

	a->addr = regs->regs[1];
	a->buf = (void *)regs->regs[2];
	a->len = (int)regs->regs[3];
	return 0;
}

static int cb_remote_vm_ret(struct kretprobe_instance *ri,
			    struct pt_regs *regs)
{
	struct cb_remote_args *a = (struct cb_remote_args *)ri->data;
	long n = regs_return_value(regs);

	if (n <= 0 || !a->buf || a->len <= 0)
		return 0;
	if (n < a->len)
		a->len = (int)n;
	cb_fixup_remote_read(a->addr, a->buf, a->len);
	return 0;
}

static struct kretprobe cb_remote_krp = {
	.kp.symbol_name = "access_remote_vm",
	.entry_handler = cb_remote_vm_entry,
	.handler = cb_remote_vm_ret,
	.data_size = sizeof(struct cb_remote_args),
	.maxactive = 64,
};
static int cb_kp_remote_reg;


/* mm_release(struct task_struct *tsk, struct mm_struct *mm)
 * 进程退出/exec 时 mm 生命周期结束。若此时 g_cb_mm 还指着这个 mm,
 * 不清理则 g_cb_mm 悬空指向即将被 mmput 释放的 mm_struct,
 * 后续任何异常路径 cb_switch_page_raw 访问 g_cb_mm->pgd = use-after-free
 * -> 内核崩溃 / 看门狗重启。 */
static int cb_mm_release_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct mm_struct *mm;

	if (READ_ONCE(g_wind_unloading))
		return 0;

	(void)p;
	mm = (struct mm_struct *)regs->regs[1];
	if (!mm)
		return 0;
	/* 只清理目标进程自己的 mm, 其它进程的 mm_release 不碰 */
	clonebp_release_mm(mm);
	return 0;
}

static struct kprobe cb_mm_release_kp = {
	.symbol_name = "mm_release",
	.pre_handler = cb_mm_release_pre,
};
static int cb_kp_mmrel_reg;

static struct kprobe cb_el0_sync_kp = {
	.symbol_name = "el0t_64_sync_handler",
	.pre_handler = cb_el0_sync_pre,
};
static struct kprobe cb_mprotect_kp = {
	.symbol_name = "do_mprotect_pkey",
	.pre_handler = cb_mprotect_pre,
};
static int cb_kp_el0_sync_reg;
static int cb_kp_mprot_reg;

static int cb_install_hooks(void)
{
	int ret;

	/* el0t_64_sync_handler: EL0 同步异常总入口, 单 hook 覆盖 IABT/DABT/BRK。
	 * do_mem_abort + brk_handler 都被 NOKPROBE 保护, 且真机 6.6 无
	 * do_el0_brk64 符号、FUNCTION_TRACER=n 无 ftrace, 只能挂这个上游。 */
	if (!cb_kp_el0_sync_reg) {
		ret = register_kprobe(&cb_el0_sync_kp);
		if (ret < 0) {
			/* NOKPROBE 黑名单 (-19/-22): kprobe 挂不上,
			 * 降级到 inline hook (patch 首指令 b 跳板)。 */
			pr_warn("[clonebp] el0t_64_sync_handler kprobe 被黑名单挡住 %d, "
				"改用 inline hook\n", ret);
			ret = cb_el0_inline_install();
			if (ret < 0) {
				pr_err("[clonebp] inline hook 失败 %d\n", ret);
				return ret;
			}
			cb_kp_el0_sync_reg = 1;
		} else {
			cb_kp_el0_sync_reg = 1;
		}
	}
	if (!cb_kp_mprot_reg) {
		ret = register_kprobe(&cb_mprotect_kp);
		if (ret < 0)
			pr_warn("[clonebp] do_mprotect_pkey unavailable %d, "
				"mprotect 会暴露影子页\n", ret);
		else
			cb_kp_mprot_reg = 1;
	}
	if (!cb_kp_remote_reg) {
		ret = register_kretprobe(&cb_remote_krp);
		if (ret < 0)
			pr_warn("[clonebp] access_remote_vm 挂不上 %d, "
				"process_vm_readv 会看到原始页\n", ret);
		else
			cb_kp_remote_reg = 1;
	}
	if (!cb_kp_mmrel_reg) {
		ret = register_kprobe(&cb_mm_release_kp);
		if (ret < 0)
			pr_warn("[clonebp] mm_release 挂不上 %d, "
				"目标进程退出后 g_cb_mm 可能悬空\n", ret);
		else
			cb_kp_mmrel_reg = 1;
	}
	return 0;
}

static void cb_remove_hooks(void)
{
	if (cb_kp_mmrel_reg) {
		unregister_kprobe(&cb_mm_release_kp);
		cb_kp_mmrel_reg = 0;
	}
	if (cb_kp_remote_reg) {
		unregister_kretprobe(&cb_remote_krp);
		cb_kp_remote_reg = 0;
	}
	if (cb_kp_mprot_reg) {
		unregister_kprobe(&cb_mprotect_kp);
		cb_kp_mprot_reg = 0;
	}
	if (cb_kp_el0_sync_reg) {
		if (cb_el0_inlined)
			cb_el0_inline_uninstall();
		else
			unregister_kprobe(&cb_el0_sync_kp);
		cb_kp_el0_sync_reg = 0;
	}
}

/* ============================================================
 * 三、接口层
 * ============================================================ */

static struct clonebp_point *cb_alloc_point(void)
{
	int i;

	for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
		if (!g_cb_points[i].active && g_cb_points[i].user_addr == 0) {
			memset(&g_cb_points[i], 0, sizeof(g_cb_points[i]));
			return &g_cb_points[i];
		}
	}
	return NULL;
}

static struct clonebp_page *cb_alloc_page(void)
{
	int i;

	for (i = 0; i < CB_MAX_PAGES_TOTAL; ++i) {
		if (!g_cb_pages[i].inited) {
			memset(&g_cb_pages[i], 0, sizeof(g_cb_pages[i]));
			spin_lock_init(&g_cb_pages[i].lock);
			atomic_set(&g_cb_pages[i].state, 0);
			return &g_cb_pages[i];
		}
	}
	return NULL;
}

/* 建立(或复用)页克隆 */
static struct clonebp_page *cb_page_get(struct mm_struct *mm, uint64_t addr,
					u32 offset, u32 imm, const u8 *patch, u32 patch_len)
{
	uint64_t page_base = addr & PAGE_MASK;
	struct clonebp_page *cp = cb_find_page(page_base);
	pmd_t *pmd = NULL;
	pte_t *ptep;
	pte_t pte;
	struct page *orig;

	if (cp) {
		cp->refcnt++;
		return cp;
	}

	cp = cb_alloc_page();
	if (!cp)
		return NULL;

	mmap_read_lock(mm);
	ptep = cb_pte_get(mm, page_base, &pmd);
	if (!ptep) {
		mmap_read_unlock(mm);
		return NULL;
	}
	pte = *ptep;
	if (!pte_present(pte) || pte_cont(pte)) {
		mmap_read_unlock(mm);
		return NULL;
	}
	orig = pte_page(pte);
	if (!orig) {
		mmap_read_unlock(mm);
		return NULL;
	}
	get_page(orig);
	mmap_read_unlock(mm);

	cp->va_page = page_base;
	cp->user_va = page_base;
	cp->orig_page[0] = orig;
	cp->orig_page[1] = NULL;
	cp->orig_pte = pte_val(pte);
	cp->shadow_page = cb_clone_page(orig, offset, imm, patch, patch_len);
	if (!cp->shadow_page) {
		put_page(orig);
		cb_stat_inc(CLONEBP_ST_CLONE_FAIL);
		return NULL;
	}
	cp->refcnt = 1;
	cp->inited = 1;
	g_cb_page_cnt++;
	return cp;
}

static int clonebp_set(struct task_struct *task, const void __user *uconf, uint32_t count)
{
	struct mm_struct *mm;
	int i, ok = 0;

	if (!task || !uconf || count == 0 || count > CLONEBP_MAX_POINTS)
		return -EINVAL;

	mm = get_task_mm(task);
	if (!mm)
		return -ESRCH;

	if (cb_install_hooks() < 0) {
		wind_mmput(mm);
		return -ENODEV;
	}

	mutex_lock(&g_cb_lock);
	if (g_cb_mm && g_cb_mm != mm) {
		/* 只允许单目标 mm, 避免异常路径歧义 */
		mutex_unlock(&g_cb_lock);
		wind_mmput(mm);
		return -EBUSY;
	}
	g_cb_mm = mm;

	for (i = 0; i < (int)count; ++i) {
		struct clonebp_point *pt;
		CLONEBP_POINT_CONFIG cfg;
		struct clonebp_page *cp;
		u32 offset;

		if (copy_from_user(&cfg, (const void __user *)uconf + i * sizeof(cfg), sizeof(cfg)))
			break;
		if (!cfg.addr)
			continue;

		pt = cb_alloc_point();
		if (!pt)
			break;
		offset = (u32)(cfg.addr & ~PAGE_MASK);
		pt->user_addr = cfg.addr;
		pt->page_base = cfg.addr & PAGE_MASK;
		pt->mode = cfg.mode;
		pt->reg_base = cfg.reg_base;
		pt->reg_mask = cfg.reg_mask;
		pt->freg_base = cfg.freg_base;
		pt->freg_mask = cfg.freg_mask;
		pt->flags = cfg.flags;
		pt->imm = cfg.imm ? cfg.imm : (u32)(CLONEBP_BRK_IMM_BASE + i);
		memcpy(pt->reg_val, cfg.reg_val, sizeof(pt->reg_val));
		memcpy(pt->freg_val, cfg.freg_val, sizeof(pt->freg_val));
		pt->freg_width = cfg.freg_width;
		memcpy(pt->freg_val64, cfg.freg_val64, sizeof(pt->freg_val64));
		memcpy(pt->freg_val64_hi, cfg.freg_val64_hi,
		       sizeof(pt->freg_val64_hi));
		pt->fpcr_mask = cfg.fpcr_mask;
		pt->fpcr_val = cfg.fpcr_val;
		pt->tpidrro_val = cfg.tpidrro_val;
		pt->tpidrro_mask = cfg.tpidrro_mask;

		cp = cb_page_get(mm, cfg.addr, offset, pt->imm, cfg.patch, cfg.patch_len);
		if (!cp) {
			memset(pt, 0, sizeof(*pt));
			break;
		}
		pt->page = cp;
		pt->active = 1;
		g_cb_point_cnt++;
		ok++;
	}
	/*
	 * 安装完成必须切到影子页（执行看补丁）。
	 * 旧代码这里传 0，而 cb_switch_page_raw() 首行就是
	 * "state == 目标态就返回"，新页 state 恰好是 0，PTE 原封不动，
	 * BRK 永远不触发 —— clonebp 只是"返回成功"。
	 */
	for (i = 0; i < g_cb_page_cnt && ok > 0; ++i) {
		int ret;

		if (!g_cb_pages[i].inited)
			continue;
		ret = cb_switch_page(mm, &g_cb_pages[i], CLONEBP_STATE_SHADOW);
		if (ret < 0) {
			pr_warn("[clonebp] 页 %llx 切影子页失败 %d\n",
				(unsigned long long)g_cb_pages[i].user_va, ret);
			ok = 0;
		}
	}
	/* 全部点创建失败/切页失败: 回滚并释放 get_task_mm 的引用,
	 * 否则残留单目标绑定 + mm 引用泄漏 */
	if (ok == 0) {
		for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
			if (g_cb_points[i].page) {
				cb_restore_pte(mm, g_cb_points[i].page);
				cb_page_release(g_cb_points[i].page);
			}
			memset(&g_cb_points[i], 0, sizeof(g_cb_points[i]));
		}
		g_cb_point_cnt = 0;
		for (i = 0; i < CB_MAX_PAGES_TOTAL; ++i)
			if (g_cb_pages[i].inited)
				cb_page_release(&g_cb_pages[i]);
		g_cb_page_cnt = 0;
		g_cb_mm = NULL;
		mutex_unlock(&g_cb_lock);
		wind_mmput(mm);
		return -EFAULT;
	}
	mutex_unlock(&g_cb_lock);
	return ok;
}

static void cb_page_release(struct clonebp_page *cp)
{
	if (!cp || !cp->inited)
		return;
	if (--cp->refcnt > 0)
		return;
	if (cp->shadow_page) {
		__free_page(cp->shadow_page);
		cp->shadow_page = NULL;
	}
	if (cp->orig_page[0]) {
		put_page(cp->orig_page[0]);
		cp->orig_page[0] = NULL;
	}
	cp->inited = 0;
	cp->ptep = NULL;
	if (g_cb_page_cnt > 0)
		g_cb_page_cnt--;
}

int clonebp_remove_all(struct mm_struct *mm)
{
	int i;

	if (!mm)
		mm = g_cb_mm;

	if (!mm) {
		if (g_cb_point_cnt) {
			pr_err("[clonebp] remove: g_cb_mm 为空, 拒绝释放(否则 PTE 指着已释放页)\n");
			return -EINVAL;
		}
		return 0;
	}

	mutex_lock(&g_cb_lock);
	for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
		int rr;

		if (!g_cb_points[i].page) {
			memset(&g_cb_points[i], 0, sizeof(g_cb_points[i]));
			continue;
		}
		rr = cb_restore_pte(mm, g_cb_points[i].page);
		if (rr) {
			/* 还原失败: 绝不能释放影子页, 否则 PTE 指向已释放页 */
			pr_err("[clonebp] point %d restore 失败 %d, 保留页面\n",
			       i, rr);
			mutex_unlock(&g_cb_lock);
			return rr;
		}
		cb_page_release(g_cb_points[i].page);
		memset(&g_cb_points[i], 0, sizeof(g_cb_points[i]));
	}
	g_cb_point_cnt = 0;
	for (i = 0; i < CB_MAX_PAGES_TOTAL; ++i) {
		if (g_cb_pages[i].inited)
			cb_page_release(&g_cb_pages[i]);
	}
	g_cb_page_cnt = 0;
	g_cb_mm = NULL;
	mutex_unlock(&g_cb_lock);
	cb_remove_hooks();
	/* 释放 clonebp_set 里 get_task_mm 拿到的 mm 引用 (补泄漏) */
	if (mm)
		wind_mmput(mm);
	return 0;
}

int clonebp_clear_records(struct mm_struct *mm, int32_t point_index)
{
	int i;

	(void)mm;
	mutex_lock(&g_cb_lock);
	for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
		if (point_index >= 0 && i != point_index)
			continue;
		g_cb_points[i].hits = 0;
		g_cb_points[i].trigger_pc = 0;
		g_cb_points[i].hit_addr = 0;
	}
	mutex_unlock(&g_cb_lock);
	return 0;
}

/* 自愈: 页被重新映射/回收后重新克隆并重装影子页 */
int clonebp_refresh(struct mm_struct *mm)
{
	int i, n = 0;

	if (!mm)
		mm = g_cb_mm;
	if (!mm)
		return -ESRCH;

	mutex_lock(&g_cb_lock);
	for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
		struct clonebp_point *pt = &g_cb_points[i];
		struct clonebp_page *cp;
		pmd_t *pmd = NULL;
		pte_t *ptep;

		if (!pt->active)
			continue;
		mmap_read_lock(mm);
		ptep = cb_pte_get(mm, pt->page_base, &pmd);
		if (!ptep || !pte_present(*ptep)) {
			mmap_read_unlock(mm);
			continue;
		}
		mmap_read_unlock(mm);
		cp = pt->page;
		if (!cp)
			continue;
		/* 先恢复原 PTE 再释放影子页，否则目标一访问就是 UAF */
		cb_restore_pte(mm, cp);
		if (cp->shadow_page) {
			__free_page(cp->shadow_page);
			cp->shadow_page = NULL;
		}
		cp->shadow_page = cb_clone_page(cp->orig_page[0],
					       (u32)(pt->user_addr & ~PAGE_MASK),
					       pt->imm, NULL, 0);
		if (cp->shadow_page) {
			cb_switch_page(mm, cp, CLONEBP_STATE_SHADOW);
			n++;
		}
	}
	mutex_unlock(&g_cb_lock);
	return n;
}

/* fork: 复制页表前暂停影子映射, 复制后只恢复父进程 */
void clonebp_fork_pause(struct mm_struct *mm)
{
	int i;

	mutex_lock(&g_cb_lock);
	for (i = 0; i < CB_MAX_PAGES_TOTAL; ++i)
		if (g_cb_pages[i].inited)
			cb_restore_pte(mm, &g_cb_pages[i]);
	mutex_unlock(&g_cb_lock);
}

void clonebp_fork_resume(struct mm_struct *mm)
{
	int i;

	mutex_lock(&g_cb_lock);
	for (i = 0; i < CB_MAX_PAGES_TOTAL; ++i)
		if (g_cb_pages[i].inited && g_cb_pages[i].shadow_page) {
			atomic_set(&g_cb_pages[i].state, -1);
			cb_switch_page(mm, &g_cb_pages[i], 1);
		}
	mutex_unlock(&g_cb_lock);
}

void clonebp_release_mm(struct mm_struct *mm)
{
	int i;

	if (!mm || READ_ONCE(g_cb_mm) != mm)
		return;

	/* mm_release 的 kprobe pre_handler 里跑, 异常上下文(preempt_disable)
	 * 不可睡眠: mutex_lock / mmap_read_lock / unregister_kprobe /
	 * mmput(might_sleep) 都不能用。只做原子清理:
	 *   1) 影子页切回原始页(此时页表还在, cb_pte_get 遍历安全)
	 *   2) 释放影子/原始页(cb_page_release 纯原子)
	 *   3) g_cb_mm=NULL 让所有异常路径早退
	 *   4) 释放 clonebp_set 里 get_task_mm 加的 mm_users 引用。
	 *      mmput_async 在真机未导出(insmod Unknown symbol err -2),
	 *      这里等价用 atomic_dec: mm_release 在 exit_mm 末尾 mmput
	 *      之前调用, 进程自己的 mm_users 引用还在(mm_users>=2), 减 1
	 *      后不归零, 不会进 __mmput(不 sleep), mm_struct 由进程自己的
	 *      mmput 释放。mmget/mmput 本就直接操作 mm->mm_users, 合法。
	 * hook 留着: g_cb_mm=NULL 后异常路径早退, 下次 clonebp_set
	 * 复用已挂 hook, 或 module_exit 统一摘。 */
	for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
		if (g_cb_points[i].page) {
			cb_restore_pte(mm, g_cb_points[i].page);
			cb_page_release(g_cb_points[i].page);
		}
		memset(&g_cb_points[i], 0, sizeof(g_cb_points[i]));
	}
	g_cb_point_cnt = 0;
	for (i = 0; i < CB_MAX_PAGES_TOTAL; ++i) {
		if (g_cb_pages[i].inited)
			cb_page_release(&g_cb_pages[i]);
	}
	g_cb_page_cnt = 0;
	WRITE_ONCE(g_cb_mm, NULL);
	atomic_dec(&mm->mm_users);
}

int clonebp_module_init(void)
{
	g_cb_points = kzalloc(sizeof(struct clonebp_point) * CLONEBP_MAX_POINTS,
			      GFP_KERNEL);
	if (!g_cb_points)
		return -ENOMEM;
	g_cb_point_cnt = 0;
	g_cb_page_cnt = 0;
	g_cb_mm = NULL;
	return 0;
}

void clonebp_module_exit(void)
{
	/* 顺序不能反: 页还挂在影子态时把 do_mem_abort hook 摘了,
	 * 之后用户读这一页就没人换回来 -> 直接 SIGSEGV。 */
	if (g_cb_mm)
		clonebp_remove_all(g_cb_mm);
	cb_remove_hooks();
	kfree(g_cb_points);
	g_cb_points = NULL;
}

/* 按 pid 安装: req = { uint32 pid; uint32 point_count; CLONEBP_POINT_CONFIG points[]; } */
int clonebp_set_pid(uint32_t pid_arg, const void __user *ureq)
{
	struct task_struct *task;
	struct mm_struct *mm;
	uint32_t count = 0;
	uint32_t pid = pid_arg;
	const void __user *points;
	int ret;

	if (!ureq)
		return -EINVAL;
	if (copy_from_user(&pid, (const void __user *)ureq, sizeof(pid)))
		return -EFAULT;
	if (copy_from_user(&count, (const void __user *)((uintptr_t)ureq + 4), sizeof(count)))
		return -EFAULT;
	points = (const void __user *)((uintptr_t)ureq + 8);
	if (count == 0 || count > CLONEBP_MAX_POINTS)
		return -EINVAL;

	rcu_read_lock();
	task = find_task_by_vpid((pid_t)pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;

	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm)
		return -ESRCH;
	wind_mmput(mm);

	/* clonebp_set 内部再次 get_task_mm, 这里只做存在性校验 */
	rcu_read_lock();
	task = find_task_by_vpid((pid_t)pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;
	ret = clonebp_set(task, points, count);
	put_task_struct(task);
	return ret;
}

/* ---- OP_CLONEBP_SET_RECORD: 就地改单个点的写回配置 ----
 * 已经装好的点不用先拆再装, 直接改 reg 族 / freg 族 / mode / flags。
 * addr / patch / imm 属于装载期的东西, 这里不动。
 */
int clonebp_set_record(uint32_t pid, uint32_t point_index,
		       const CLONEBP_POINT_CONFIG *cfg)
{
	struct clonebp_point *pt;
	int ret = 0;

	(void)pid;   /* 目前单目标 mm, pid 只用于将来多目标校验 */

	if (!cfg)
		return -EINVAL;
	if (point_index >= (uint32_t)CLONEBP_MAX_POINTS)
		return -EINVAL;

	mutex_lock(&g_cb_lock);

	if (point_index >= (uint32_t)g_cb_point_cnt) {
		ret = -ENOENT;
		goto out;
	}
	pt = &g_cb_points[point_index];
	if (!pt->active) {
		ret = -ENOENT;
		goto out;
	}

	/* 只认这几个字段, 其余保持装载时的值 */
	pt->mode      = cfg->mode;
	pt->flags     = cfg->flags;
	pt->reg_base  = cfg->reg_base;
	pt->reg_mask  = cfg->reg_mask;
	memcpy(pt->reg_val, cfg->reg_val, sizeof(pt->reg_val));
	pt->freg_base = cfg->freg_base;
	pt->freg_mask = cfg->freg_mask;
	memcpy(pt->freg_val, cfg->freg_val, sizeof(pt->freg_val));
	pt->freg_width = cfg->freg_width;
	memcpy(pt->freg_val64, cfg->freg_val64, sizeof(pt->freg_val64));
	memcpy(pt->freg_val64_hi, cfg->freg_val64_hi,
	       sizeof(pt->freg_val64_hi));
	pt->fpcr_mask = cfg->fpcr_mask;
	pt->fpcr_val = cfg->fpcr_val;
	pt->tpidrro_val = cfg->tpidrro_val;
	pt->tpidrro_mask = cfg->tpidrro_mask;

out:
	mutex_unlock(&g_cb_lock);
	return ret;
}

int clonebp_get_config(void *uout)
{
	CLONEBP_CONFIG cfg;

	if (!uout)
		return -EINVAL;
	memset(&cfg, 0, sizeof(cfg));
	mutex_lock(&g_cb_lock);
	cfg.active_count = (uint32_t)g_cb_point_cnt;
	cfg.shadow_pages = (uint32_t)g_cb_page_cnt;
	mutex_unlock(&g_cb_lock);
	cfg.faults_in_i = (uint64_t)atomic64_read(&g_cb_stat[CLONEBP_ST_IFAULT_IN]);
	cfg.faults_in_d = (uint64_t)atomic64_read(&g_cb_stat[CLONEBP_ST_DFAULT_IN]);
	cfg.brk_hits = (uint64_t)atomic64_read(&g_cb_stat[CLONEBP_ST_BRK_HIT]);
	cfg.tlb_flushes = (uint64_t)atomic64_read(&g_cb_stat[CLONEBP_ST_TLB_FLUSH]);
	cfg.clone_ok = (uint64_t)atomic64_read(&g_cb_stat[CLONEBP_ST_CLONE_OK]);
	cfg.clone_fail = (uint64_t)atomic64_read(&g_cb_stat[CLONEBP_ST_CLONE_FAIL]);
	memcpy(uout, &cfg, sizeof(cfg));
	return 0;
}

int clonebp_set_timing(CLONEBP_TIMING_CONFIG *cfg)
{
	if (!cfg)
		return -EINVAL;
	if (cfg->mode == 0xFFFFFFFFU)   /* 只读哨兵: 不改配置 */
		return 0;
	if (cfg->mode & ~(CB_TM_BALANCE | CB_TM_JITTER))
		return -EINVAL;
	if (cfg->target_ns > CB_TM_PAD_MAX || cfg->jitter_ns > CB_TM_PAD_MAX)
		return -EINVAL;
	if (cfg->bailout_max == 0 || cfg->bailout_max > 4096)
		return -EINVAL;
	WRITE_ONCE(g_cb_tm.target_ns, cfg->target_ns);
	WRITE_ONCE(g_cb_tm.jitter_ns, cfg->jitter_ns);
	WRITE_ONCE(g_cb_tm.bailout_max, cfg->bailout_max);
	WRITE_ONCE(g_cb_tm.mode, cfg->mode);
	return 0;
}

int clonebp_get_timing(CLONEBP_TIMING_CONFIG *cfg)
{
	if (!cfg)
		return -EINVAL;
	memset(cfg, 0, sizeof(*cfg));
	cfg->mode = READ_ONCE(g_cb_tm.mode);
	cfg->target_ns = READ_ONCE(g_cb_tm.target_ns);
	cfg->jitter_ns = READ_ONCE(g_cb_tm.jitter_ns);
	cfg->bailout_max = READ_ONCE(g_cb_tm.bailout_max);
	cfg->cost_ns = (uint64_t)atomic64_read(&g_cb_tm.cost_ns);
	cfg->pad_ns = (uint64_t)atomic64_read(&g_cb_tm.pad_ns);
	cfg->evt_cnt = (uint64_t)atomic64_read(&g_cb_tm.evt_cnt);
	return 0;
}

void clonebp_get_diag(uint32_t *active, uint32_t *pages,
		      uint32_t *brk_hits, uint32_t *tlb_flush)
{
	/* g_cb_point_cnt / g_cb_page_cnt 由 g_cb_lock 保护;
	 * 统计数组是 atomic64, 直接读即可。 */
	mutex_lock(&g_cb_lock);
	if (active) {
		/* 数真正的活跃点: ONESHOT 命中后 active 会清 0,
		 * 但 g_cb_point_cnt 是分配数, 不会减。 */
		int i, n = 0;

		for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
			if (g_cb_points[i].active && g_cb_points[i].page)
				n++;
		}
		*active = (uint32_t)n;
	}
	if (pages)
		*pages = (uint32_t)g_cb_page_cnt;
	mutex_unlock(&g_cb_lock);

	if (brk_hits)
		*brk_hits = (uint32_t)atomic64_read(&g_cb_stat[CLONEBP_ST_BRK_HIT]);
	if (tlb_flush)
		*tlb_flush = (uint32_t)atomic64_read(&g_cb_stat[CLONEBP_ST_TLB_FLUSH]);
}

int clonebp_get_records(uint32_t point_index, uint32_t start,
			CLONEBP_RECORD *recs, uint32_t cap, uint32_t *count_out)
{
	CLONEBP_RECORD r;
	int i;

	if (!recs || cap == 0 || !count_out)
		return -EINVAL;
	*count_out = 0;
	mutex_lock(&g_cb_lock);
	for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
		struct clonebp_point *pt = &g_cb_points[i];

		if (!pt->user_addr)
			continue;
		if (point_index != (uint32_t)-1 && (uint32_t)i != point_index)
			continue;
		if (*count_out < start)
			continue;
		if (*count_out - start >= cap)
			break;
		memset(&r, 0, sizeof(r));
		r.trigger_pc = pt->trigger_pc;
		r.hit_addr = pt->user_addr;
		r.hits = (uint32_t)pt->hits;
		recs[*count_out - start] = r;
		(*count_out)++;
	}
	mutex_unlock(&g_cb_lock);
	return 0;
}
