#include <linux/module.h>
extern bool g_wind_unloading;
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/mmu_context.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/highmem.h>
#include <linux/uaccess.h>
#include <linux/delay.h>
#include <linux/pid.h>
#include <linux/ktime.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif
#include <asm/ptrace.h>
#include <asm/pgalloc.h>
#include <asm/tlbflush.h>
#include <asm/insn.h>
#include <asm/fpsimd.h>
#include <asm/sysreg.h>
#include "sym.h"
#include "memory.h"
#include "compat.h"
#include "el0t.h"
#include "clonebp.h"
#include "emo_vm.h"
bool g_wind_fp_writeback = true;
module_param_named(wind_fp_writeback, g_wind_fp_writeback, bool, 0644);
MODULE_PARM_DESC(wind_fp_writeback,
		 "浮点寄存器写回总开关, 0=只用内存改写 (默认 1)");
#define CB6_SLOTS		16
#define CB6_RECS		15
#define CB6_PAGES		16
struct cb6_hit {
	u64 regs[31];
	u64 sp;
	u64 pc;
};
struct cb6_slot {
	u8  active;
	u32 pid;
	u64 insn;
	u64 page;
	u64 hits;
	u64 last_pc;
	u64 mode;
	u64 flags;
	struct cb6_hit rec[CB6_RECS];
	u32 head;
	u32 count;
	u8  pad_fb8[0x8];
	u8  fpsimd[0x210];
	u8  reg_en;
	u32 reg_mask;
	u64 reg_val[31];
	u8  freg_en;
	u32 freg_mask;
	u64 freg_lo[32];
	u64 freg_hi[32];
	u8  sp_en;
	u64 sp_val;
	u64 pad;
};
struct cb6_page {
	u64 orig_pte;
	u64 va;
	u8  active;
};
static struct cb6_slot g_slots[CB6_SLOTS];
static struct cb6_page g_pages[CB6_PAGES];
static struct mm_struct *g_tlbp_mm;
static DEFINE_SPINLOCK(g_tlbp_lock);
static DEFINE_MUTEX(g_tlbp_mutex);
static u8 g_tlbp_hooked;
static u8 g_tlbp_stopping;
static atomic64_t g_cb_stat[CLONEBP_ST_MAX];
static CLONEBP_TIMING_CONFIG g_cb_timing = {
	.mode = 0, .target_ns = 20000, .bailout_max = 64,
};
#define CB6_PTE_UXN	(1ULL << 54)
#define CB6_PTE_MARK	(1ULL << 58)
#define CB6_PTE_CONT	(1ULL << 52)
#define CB6_VA_MASK	(~0xfffULL)
#define CB6_ESR_EC(e)		(((e) >> 26) & 0x3f)
#define CB6_ESR_ISS(e)		((e) & 0x3f)
#ifndef ESR_ELx_EC_IABT_LOW
#define ESR_ELx_EC_IABT_LOW	0x20
#endif
#ifndef ESR_ELx_EC_SOFTSTP_LOW
#define ESR_ELx_EC_SOFTSTP_LOW	0x34
#endif
#define CB6_DFSC_PERM_L3	0x0f
#ifndef PSR_SS
#define PSR_SS			(1UL << 21)
#endif
#ifndef DBG_MDSCR_SS
#define DBG_MDSCR_SS		(1UL << 0)
#endif
#ifndef SYS_MDSCR_EL1
#define SYS_MDSCR_EL1		sys_reg(2, 0, 0, 2, 2)
#endif
static void cb6_clear_pages(void);
static void cb6_slot_reset(struct cb6_slot *s);
static bool cb6_page_matches(struct cb6_page *pg, struct mm_struct *mm);
static int  cb6_write_pte(struct mm_struct *mm, unsigned long va, u64 val);
static struct cb6_page *cb6_find_page(u64 va);
static void cb6_clear_monitors(void);
static inline void cb6_stat_inc(int idx)
{
	if (idx >= 0 && idx < CLONEBP_ST_MAX)
		atomic64_inc(&g_cb_stat[idx]);
}
#define CB6_E_NONE	0
#define CB6_E_WALK	1
#define CB6_E_NOPTE	2
#define CB6_E_WRITE	3
#define CB6_E_ADD	4
static atomic_t g_cb_err_stage = ATOMIC_INIT(CB6_E_NONE);
static atomic_t g_cb_err_code;
static atomic64_t g_cb_err_va;
/* 这个 ko 里 pr_info / pr_err / printk 全被 windlog.h 编译成空, 失败现场
 * 只能从这里掏: /sys/module/wind/parameters/diag 的 clonebp-lasterr 一行。 */
static void cb6_note_err(int stage, u64 va, int code)
{
	atomic_set(&g_cb_err_stage, stage);
	atomic_set(&g_cb_err_code, code);
	atomic64_set(&g_cb_err_va, (s64)va);
}
int clonebp_last_error(char *buf, size_t len)
{
	int n;

	if (!buf || len < 24)
		return 0;
	if (atomic_read(&g_cb_err_stage) == CB6_E_NONE)
		return snprintf(buf, len, "clonebp-lasterr: none\n");
	n = snprintf(buf, len, "clonebp-lasterr: stage=%d err=%d va=%#llx\n",
		     atomic_read(&g_cb_err_stage), atomic_read(&g_cb_err_code),
		     (unsigned long long)atomic64_read(&g_cb_err_va));
	return n < (int)len ? n : (int)len - 1;
}
/*
 * 页表遍历统一走 memory.c 的 wind_shadow_pte_get()/wind_shadow_pte_set():
 * 它们内部用 wind_mm_pte_locate() (iremap 页表页 -> 读写 -> vunmap), 和
 * READ_MEM/WRITE_MEM 用的是同一条已经跑通的路, 不依赖 pgd_bad()/pmd_bad()/
 * pmd_page_vaddr() 这些在不同页表级数下语义不一致的宏。
 *
 * 必须换掉旧实现的两个原因:
 *  1) 6.5 起 pte_unmap() 的语义变了, 6.6 里它直接展开成 rcu_read_unlock();
 *     而 >=6.5 分支是用 pmd_page_vaddr() 自己算 pte 指针、根本没有配对
 *     pte_offset_map() 里的 rcu_read_lock()。旧代码每写一次 PTE 就多一次
 *     rcu_read_unlock(), RCU 计数被拉负 -> Oops -> 设备重启。
 *  2) 页表走不到 / 页不在时旧代码一律返回 -EFAULT(-14), 现场看到的就是
 *     "CLONEBP_SET 安装 1 个点: ret=-14", 却看不出卡在哪一层。
 */
static int cb6_pte_get(struct mm_struct *mm, unsigned long va, u64 *out)
{
	int err = -EINVAL;
	u64 v;

	if (!mm || !out)
		return -EINVAL;
	v = wind_shadow_pte_get(mm, va, &err);
	if (err) {
		cb6_note_err(CB6_E_WALK, (u64)va, err);
		return -ENOENT;		/* 页表走不到: va 根本没映射 */
	}
	if (!(v & 1)) {
		cb6_note_err(CB6_E_NOPTE, (u64)va, -EFAULT);
		return -EFAULT;		/* 页表项在但页不在: 没 touch / 被换出 */
	}
	*out = v;
	return 0;
}

static int cb6_write_pte(struct mm_struct *mm, unsigned long va, u64 val)
{
	int ret;

	if (!mm)
		return -EINVAL;
	ret = wind_shadow_pte_set(mm, va, ~0ULL, val & ~CB6_PTE_CONT);
	if (ret) {
		cb6_note_err(CB6_E_WRITE, (u64)va, ret);
		return -EFAULT;
	}
	cb6_stat_inc(CLONEBP_ST_TLB_FLUSH);
	return 0;
}
static struct cb6_page *cb6_find_page(u64 va)
{
	u64 base = va & CB6_VA_MASK;
	int i;
	for (i = 0; i < CB6_PAGES; i++)
		if (g_pages[i].va && g_pages[i].va == base)
			return &g_pages[i];
	return NULL;
}
static struct cb6_page *cb6_find_free_page(void)
{
	int i;
	for (i = 0; i < CB6_PAGES; i++)
		if (!g_pages[i].va)
			return &g_pages[i];
	return NULL;
}
static void cb6_clear_monitors(void)
{
	struct mm_struct *mm;
	unsigned long flags;
	int i;
	spin_lock_irqsave(&g_tlbp_lock, flags);
	mm = g_tlbp_mm;
	g_tlbp_mm = NULL;
	for (i = 0; i < CB6_SLOTS; i++)
		cb6_slot_reset(&g_slots[i]);
	cb6_clear_pages();
	g_tlbp_stopping = 0;
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	if (mm)
		mmput(mm);
}
static void cb6_clear_pages(void)
{
	int i;
	for (i = 0; i < CB6_PAGES; i++) {
		g_pages[i].va = 0;
		g_pages[i].orig_pte = 0;
		g_pages[i].active = 0;
	}
}
static void cb6_drop_all_pages(void)
{
	struct cb6_page snap[CB6_PAGES];
	struct mm_struct *mm = g_tlbp_mm;
	int i;
	if (!mm)
		return;
	memcpy(snap, g_pages, sizeof(snap));
	g_tlbp_stopping = 1;
	kh_mmap_read_lock(mm);
	for (i = 0; i < CB6_PAGES; i++) {
		if (!snap[i].va || !snap[i].active)
			continue;
		if (!cb6_page_matches(&snap[i], mm)) {
			g_pages[i].active = 0;
			continue;
		}
		if (!cb6_write_pte(mm, snap[i].va, snap[i].orig_pte))
			g_pages[i].active = 0;
	}
	kh_mmap_read_unlock(mm);
}
static bool cb6_page_matches(struct cb6_page *pg, struct mm_struct *mm)
{
	u64 pte = 0;

	if (!mm || !pg)
		return false;
	if (cb6_pte_get(mm, (unsigned long)pg->va, &pte))
		return false;
	if (!(pte & CB6_PTE_UXN))
		return false;
	if ((pte & KH_PTE_PA_MASK) != (pg->orig_pte & KH_PTE_PA_MASK))
		return false;
	return true;
}
int tlbp_rearm_index(uint32_t pid, uint32_t index)
{
	struct cb6_page *pg = NULL;
	struct cb6_slot *slot;
	struct mm_struct *mm;
	unsigned long va, flags;
	u64 pte = 0, prev_orig = 0;
	int ret;

	spin_lock_irqsave(&g_tlbp_lock, flags);
	if (index >= CB6_SLOTS) {
		spin_unlock_irqrestore(&g_tlbp_lock, flags);
		return -EINVAL;
	}
	slot = &g_slots[index];
	if (!slot->active || (pid && slot->pid != pid)) {
		spin_unlock_irqrestore(&g_tlbp_lock, flags);
		return -ENOENT;
	}
	mm = g_tlbp_mm;
	if (!mm) {
		spin_unlock_irqrestore(&g_tlbp_lock, flags);
		return -ENOENT;
	}
	va = (unsigned long)(slot->page & CB6_VA_MASK);
	spin_unlock_irqrestore(&g_tlbp_lock, flags);

	/* cb6_pte_get() 会 ioremap 页表页 -> 可能睡, 不能持 g_tlbp_lock */
	kh_mmap_read_lock(mm);
	ret = cb6_pte_get(mm, va, &pte);
	if (ret)
		goto out_unlock;

	if (pte & CB6_PTE_UXN) {
		/* 已经带着"不执行"标记: 当成幂等成功, 只把页记录补齐。
		 * 旧代码这里返回 -EACCES, 客户端重装同一个点就会被当失败。 */
		spin_lock_irqsave(&g_tlbp_lock, flags);
		pg = cb6_find_page(va);
		if (!pg)
			pg = cb6_find_free_page();
		if (pg) {
			pg->va = va;
			pg->orig_pte = pte & ~CB6_PTE_UXN;
			pg->active = 1;
		}
		spin_unlock_irqrestore(&g_tlbp_lock, flags);
		if (!pg)
			ret = -ENOSPC;
		goto out_unlock;
	}

	/* 先把页记录挂上再改 PTE: 勾上 UXN 之后目标线程马上就会缺页,
	 * 缺页处理必须已经能看到 pg->active / pg->orig_pte */
	spin_lock_irqsave(&g_tlbp_lock, flags);
	pg = cb6_find_page(va);
	if (!pg) {
		pg = cb6_find_free_page();
		if (!pg) {
			spin_unlock_irqrestore(&g_tlbp_lock, flags);
			ret = -ENOSPC;
			goto out_unlock;
		}
		pg->va = va;
		pg->orig_pte = 0;
	}
	prev_orig = pg->orig_pte;
	pg->orig_pte = pte;
	pg->active = 1;
	spin_unlock_irqrestore(&g_tlbp_lock, flags);

	ret = cb6_write_pte(mm, va, pte | CB6_PTE_UXN);
	if (ret) {
		spin_lock_irqsave(&g_tlbp_lock, flags);
		pg->orig_pte = prev_orig;
		if (!prev_orig) {
			pg->active = 0;
			pg->va = 0;
		}
		spin_unlock_irqrestore(&g_tlbp_lock, flags);
	}
out_unlock:
	kh_mmap_read_unlock(mm);
	return ret;
}

static void cb6_gpr_apply(struct cb6_slot *slot, struct pt_regs *regs)
{
	int i;
	if (slot->reg_en) {
		for (i = 0; i < 31; i++)
			if (slot->reg_mask & (1u << i))
				regs->regs[i] = slot->reg_val[i];
	}
	if (slot->sp_en)
		regs->sp = slot->sp_val;
}
static void cb6_fp_save(struct cb6_slot *slot)
{
	if (!g_wind_fp_writeback)
		return;
	if (!wind_fpsimd_preserve_current_state())
		return;
	memcpy(slot->fpsimd, &current->thread.uw.fpsimd_state, sizeof(slot->fpsimd));
}
static void cb6_fp_apply(struct cb6_slot *slot)
{
	u64 *v = (u64 *)slot->fpsimd;
	int i;
	if (!slot->freg_en)
		return;
	for (i = 0; i < 32; i++) {
		if (!(slot->freg_mask & (1u << i)))
			continue;
		v[i * 2 + 0] = slot->freg_lo[i];
		v[i * 2 + 1] = slot->freg_hi[i];
	}
}
static void cb6_fp_restore(struct cb6_slot *slot)
{
	if (!g_wind_fp_writeback)
		return;
	if (!wind_fpsimd_preserve_current_state())
		return;
	memcpy(&current->thread.uw.fpsimd_state, slot->fpsimd, sizeof(slot->fpsimd));
}
static void cb6_push_record(struct cb6_slot *slot, struct pt_regs *regs)
{
	struct cb6_hit *h = &slot->rec[slot->head];
	int i;
	for (i = 0; i < 31; i++)
		h->regs[i] = regs->regs[i];
	h->sp = regs->sp;
	h->pc = regs->pc;
	slot->last_pc = regs->pc;
	slot->head = (slot->head + 1) % CB6_RECS;
	if (slot->count < CB6_RECS)
		slot->count++;
}
static struct cb6_slot *cb6_match_slot(struct pt_regs *regs)
{
	u64 insn = regs->pc & ~3ULL;
	u32 pid = current->pid;
	int i;
	for (i = 0; i < CB6_SLOTS; i++) {
		struct cb6_slot *s = &g_slots[i];
		if (!s->active || s->pid != pid || s->insn != insn)
			continue;
		return s;
	}
	return NULL;
}
noinline int cb_el0_sync_core(struct pt_regs *uregs)
{
	struct mm_struct *mm = current->mm;
	struct cb6_slot *slot;
	struct cb6_page *pg;
	unsigned long flags;
	u64 esr, pc, page, orig;
	unsigned int iter;
	struct emo_ctx ctx;
	if (!uregs || !mm)
		return 0;
	esr = read_sysreg(esr_el1);
	if (CB6_ESR_EC(esr) != ESR_ELx_EC_IABT_LOW ||
	    CB6_ESR_ISS(esr) != CB6_DFSC_PERM_L3)
		return 0;
	pc = uregs->pc;
	page = pc & CB6_VA_MASK;
	spin_lock_irqsave(&g_tlbp_lock, flags);
	if (g_tlbp_mm != mm) {
		spin_unlock_irqrestore(&g_tlbp_lock, flags);
		return 0;
	}
	pg = cb6_find_page(page);
	slot = cb6_match_slot(uregs);
	if (!pg || !pg->active || !slot) {
		spin_unlock_irqrestore(&g_tlbp_lock, flags);
		return 0;
	}
	cb6_push_record(slot, uregs);
	slot->hits++;
	g_tlbp_stopping = 1;
	cb6_stat_inc(CLONEBP_ST_BRK_HIT);
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	cb6_fp_save(slot);
	cb6_fp_apply(slot);
	cb6_gpr_apply(slot, uregs);
	for (iter = 0; iter < 0x10000; iter++) {
		u64 pc0 = uregs->pc;
		int r;
		emo_vm_ctx_sync(&ctx, uregs, pg);
		memcpy(ctx.fpsimd, slot->fpsimd, sizeof(ctx.fpsimd));
		r = emo_vm_emulate_batch(uregs, &ctx, 0);
		emo_vm_ctx_regs_out(&ctx, uregs);
		memcpy(slot->fpsimd, ctx.fpsimd, sizeof(ctx.fpsimd));
		if (r)
			break;
		if (uregs->pc == pc0)
			break;
		if ((uregs->pc & CB6_VA_MASK) != page)
			break;
		{
			struct cb6_slot *ns = cb6_match_slot(uregs);
			if (ns) {
				cb6_fp_apply(ns);
				cb6_gpr_apply(ns, uregs);
			}
		}
	}
	cb6_fp_restore(slot);
	/* cb6_write_pte() 里要 ioremap 页表页, 可能睡: 先在锁里取快照,
	 * 到锁外写回。旧代码是持着 g_tlbp_lock 直接写 PTE 的(自算 pte 指针,
	 * 不睡), 换成内存那边统一的实现以后还这么写就是
	 * "spinlock 里 sleep" -> BUG: scheduling while atomic -> 重启。 */
	spin_lock_irqsave(&g_tlbp_lock, flags);
	orig = pg->orig_pte;
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	cb6_write_pte(mm, pg->va, orig);
	spin_lock_irqsave(&g_tlbp_lock, flags);
	pg->active = 0;
	g_tlbp_stopping = 0;
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	return 1;
}
static void cb6_slot_reset(struct cb6_slot *s)
{
	memset(s, 0, sizeof(*s));
}
static struct cb6_slot *cb6_slot_get(u32 pid, u64 insn, bool *is_new)
{
	struct cb6_slot *free_slot = NULL;
	int i;
	for (i = 0; i < CB6_SLOTS; i++) {
		struct cb6_slot *s = &g_slots[i];
		if (s->active && s->pid == pid && s->insn == insn)
			return s;
		if (!s->active && !free_slot)
			free_slot = s;
	}
	if (free_slot) {
		*is_new = true;
		return free_slot;
	}
	return NULL;
}
static void cb6_apply_reg_req(struct cb6_slot *slot,
			      const CLONEBP_POINT_CONFIG *cfg)
{
	int i;
	slot->reg_en = 0;
	slot->reg_mask = 0;
	memset(slot->reg_val, 0, sizeof(slot->reg_val));
	if (!cfg->reg_mask)
		return;
	for (i = 0; i < CLONEBP_REG_MAX; i++) {
		int r = cfg->reg_base + i;
		if (!(cfg->reg_mask & (1u << i)) || r > 30)
			continue;
		slot->reg_mask |= 1u << r;
		slot->reg_val[r] = cfg->reg_val[i];
	}
	slot->reg_en = slot->reg_mask != 0;
}
static void cb6_apply_freg_req(struct cb6_slot *slot,
			       const CLONEBP_POINT_CONFIG *cfg)
{
	int i;
	slot->freg_en = 0;
	slot->freg_mask = 0;
	memset(slot->freg_lo, 0, sizeof(slot->freg_lo));
	memset(slot->freg_hi, 0, sizeof(slot->freg_hi));
	if (!cfg->freg_mask)
		return;
	for (i = 0; i < CLONEBP_FREG_MAX; i++) {
		int r = cfg->freg_base + i;
		if (!(cfg->freg_mask & (1u << i)) || r > 31)
			continue;
		slot->freg_mask |= 1u << r;
		slot->freg_lo[r] = cfg->freg_val64[i];
		slot->freg_hi[r] = 0;
	}
	slot->freg_en = slot->freg_mask != 0;
}
static int cb6_add_one(struct mm_struct *mm, u32 pid,
		       const CLONEBP_POINT_CONFIG *cfg)
{
	struct cb6_slot *slot;
	bool is_new = false;
	u64 addr = cfg->addr & ~(0xffULL << 56);
	u64 insn = addr & ~3ULL;
	int ret;

	if (!cfg)
		return -EINVAL;
	if (!addr || (addr & 3))
		return -EINVAL;
	/* 原来这里是 addr >= mm->task_size 就直接 -EFAULT; task_size 读成 0
	 * 时(结构布局对不上/内核线程)所有合法地址都会被判死, 改用兜底判定 */
	if (!wind_is_user_va(mm, (unsigned long)addr))
		return -EFAULT;
	slot = cb6_slot_get(pid, insn, &is_new);
	if (!slot)
		return -ENOSPC;
	if (is_new)
		cb6_slot_reset(slot);
	slot->pid = pid;
	slot->insn = insn;
	slot->page = insn & CB6_VA_MASK;
	slot->mode = cfg->mode;
	slot->flags = cfg->flags;
	/* 旧代码只在 SET_RECORD 里套寄存器配置, SET 时漏了: 装上去了但一次
	 * 都不会改寄存器(x0 还是原值), 就是自测里说的"假成功" */
	cb6_apply_reg_req(slot, cfg);
	cb6_apply_freg_req(slot, cfg);
	slot->sp_en = 0;
	slot->active = 1;
	ret = tlbp_rearm_index(0, (u32)(slot - g_slots));
	if (ret)
		cb6_slot_reset(slot);
	return ret;
}

int clonebp_set_pid(uint32_t pid_arg, const void __user *ureq)
{
	CLONEBP_SET_REQUEST req;
	CLONEBP_POINT_CONFIG *points;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	int i, ret = 0, ok = 0;
	if (!ureq)
		return -EINVAL;
	if (copy_from_user(&req, ureq, sizeof(req)))
		return -EFAULT;
	pid_arg = req.pid;
	if (!pid_arg || !req.point_count || req.point_count > CB6_SLOTS)
		return -EINVAL;
	points = kcalloc(req.point_count, sizeof(*points), GFP_KERNEL);
	if (!points)
		return -ENOMEM;
	if (copy_from_user(points,
			   (const u8 __user *)ureq + sizeof(req),
			   req.point_count * sizeof(*points))) {
		kfree(points);
		return -EFAULT;
	}
	mutex_lock(&g_tlbp_mutex);
	p = find_get_pid(pid_arg);
	if (!p) {
		ret = -ESRCH;
		goto out_free;
	}
	task = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	if (!task) {
		ret = -ESRCH;
		goto out_free;
	}
	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm) {
		ret = -ESRCH;
		goto out_free;
	}
	if (g_tlbp_mm && g_tlbp_mm != mm) {
		cb6_drop_all_pages();
		if (g_tlbp_hooked) {
			wind_el0t_unregister("clonebp");
			g_tlbp_hooked = 0;
		}
		cb6_clear_monitors();
	}
	if (!g_tlbp_mm)
		g_tlbp_mm = mm;
	else
		mmput(mm);
	for (i = 0; i < req.point_count; i++) {
		ret = cb6_add_one(g_tlbp_mm, pid_arg, &points[i]);
		if (ret) {
			cb6_note_err(CB6_E_ADD, (u64)points[i].addr, ret);
			break;
		}
		ok++;
	}
	if (ok && !g_tlbp_hooked) {
		if (wind_el0t_register("clonebp", cb_el0_sync_core) == 0) {
			g_tlbp_hooked = 1;
		} else {
			ret = -ENODEV;
			ok = 0;
		}
	}
out_free:
	mutex_unlock(&g_tlbp_mutex);
	kfree(points);
	/* 客户端契约(自测/App 都按这个判): 返回实际装上的点数, >=1 才算成功;
	 * 一个都没装上才回错误码。旧代码成功也返回 0, 于是永远 FAIL。 */
	return ok ? ok : ret;
}
int clonebp_del_slot(uint32_t pid, uint32_t index)
{
	struct cb6_slot *slot;
	struct cb6_page *pg;
	unsigned long flags;
	u64 page_va;
	int i, refs = 0;
	bool any = false;
	if (index >= CB6_SLOTS)
		return -ENOENT;
	mutex_lock(&g_tlbp_mutex);
	spin_lock_irqsave(&g_tlbp_lock, flags);
	slot = &g_slots[index];
	if (!slot->active || (pid && slot->pid != pid)) {
		spin_unlock_irqrestore(&g_tlbp_lock, flags);
		mutex_unlock(&g_tlbp_mutex);
		return -ENOENT;
	}
	page_va = slot->page & CB6_VA_MASK;
	memset(slot, 0, sizeof(*slot));
	for (i = 0; i < CB6_SLOTS; i++) {
		if (!g_slots[i].active)
			continue;
		any = true;
		if ((g_slots[i].page & CB6_VA_MASK) == page_va)
			refs++;
	}
	pg = refs ? NULL : cb6_find_page(page_va);
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	if (pg && pg->active && g_tlbp_mm) {
		kh_mmap_read_lock(g_tlbp_mm);
		if (cb6_page_matches(pg, g_tlbp_mm) &&
		    !cb6_write_pte(g_tlbp_mm, pg->va, pg->orig_pte)) {
			pg->active = 0;
			pg->va = 0;
			pg->orig_pte = 0;
		}
		kh_mmap_read_unlock(g_tlbp_mm);
	}
	if (!any) {
		if (g_tlbp_hooked) {
			wind_el0t_unregister("clonebp");
			g_tlbp_hooked = 0;
		}
		cb6_clear_monitors();
	}
	mutex_unlock(&g_tlbp_mutex);
	return 0;
}
int clonebp_rearm_slot(uint32_t pid, uint32_t index)
{
	if (index >= CB6_SLOTS)
		return -EINVAL;
	return tlbp_rearm_index(pid, index);
}
int clonebp_remove_all(struct mm_struct *mm)
{
	mutex_lock(&g_tlbp_mutex);
	cb6_drop_all_pages();
	if (g_tlbp_hooked) {
		wind_el0t_unregister("clonebp");
		g_tlbp_hooked = 0;
	}
	cb6_clear_monitors();
	mutex_unlock(&g_tlbp_mutex);
	return 0;
}
int clonebp_clear_records(struct mm_struct *mm, int32_t point_index)
{
	unsigned long flags;
	int i;
	spin_lock_irqsave(&g_tlbp_lock, flags);
	if (point_index < 0) {
		for (i = 0; i < CB6_SLOTS; i++) {
			g_slots[i].head = 0;
			g_slots[i].count = 0;
			g_slots[i].hits = 0;
		}
	} else if (point_index < CB6_SLOTS) {
		g_slots[point_index].head = 0;
		g_slots[point_index].count = 0;
		g_slots[point_index].hits = 0;
	}
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	return 0;
}
int clonebp_refresh(struct mm_struct *mm)
{
	int i, ret = 0;
	for (i = 0; i < CB6_SLOTS; i++) {
		if (!g_slots[i].active)
			continue;
		ret = tlbp_rearm_index(0, i);
		if (ret)
			break;
	}
	return ret;
}
int clonebp_set_record(uint32_t pid, uint32_t point_index,
		       const CLONEBP_POINT_CONFIG *cfg)
{
	struct cb6_slot *slot;
	unsigned long flags;
	if (point_index >= CB6_SLOTS || !cfg)
		return -EINVAL;
	slot = &g_slots[point_index];
	if (!slot->active || (pid && slot->pid != pid))
		return -ENOENT;
	spin_lock_irqsave(&g_tlbp_lock, flags);
	cb6_apply_reg_req(slot, cfg);
	cb6_apply_freg_req(slot, cfg);
	slot->sp_en = 0;
	slot->mode = cfg->mode;
	slot->flags = cfg->flags;
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	return tlbp_rearm_index(pid, point_index);
}
int clonebp_get_records(uint32_t point_index, uint32_t start,
			CLONEBP_RECORD *recs, uint32_t cap, uint32_t *count_out)
{
	unsigned long flags;
	struct cb6_slot *s;
	u32 n = 0, i;
	if (point_index >= CB6_SLOTS || !recs)
		return -EINVAL;
	s = &g_slots[point_index];
	spin_lock_irqsave(&g_tlbp_lock, flags);
	for (i = 0; i < CB6_RECS && n < cap; i++) {
		u32 idx = (s->head + CB6_RECS - 1 - i) % CB6_RECS;
		recs[n].trigger_pc = s->rec[idx].pc;
		recs[n].hit_addr = s->insn;
		recs[n].hits = (u32)(s->hits ? s->hits - i : 0);
		recs[n].reserved = 0;
		memcpy(recs[n].regs, s->rec[idx].regs, sizeof(recs[n].regs));
		recs[n].regs[31] = s->rec[idx].sp;
		recs[n].regs[32] = s->rec[idx].pc;
		n++;
	}
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	if (count_out)
		*count_out = n;
	return 0;
}
int clonebp_get_config(void *uout)
{
	CLONEBP_CONFIG *cfg = uout;
	int i, active = 0, pages = 0;
	if (!cfg)
		return -EINVAL;
	for (i = 0; i < CB6_SLOTS; i++)
		if (g_slots[i].active)
			active++;
	for (i = 0; i < CB6_PAGES; i++)
		if (g_pages[i].va)
			pages++;
	cfg->active_count = active;
	cfg->shadow_pages = pages;
	cfg->faults_in_i = atomic64_read(&g_cb_stat[CLONEBP_ST_IFAULT_IN]);
	cfg->faults_in_d = atomic64_read(&g_cb_stat[CLONEBP_ST_DFAULT_IN]);
	cfg->brk_hits = atomic64_read(&g_cb_stat[CLONEBP_ST_BRK_HIT]);
	cfg->tlb_flushes = atomic64_read(&g_cb_stat[CLONEBP_ST_TLB_FLUSH]);
	cfg->clone_ok = atomic64_read(&g_cb_stat[CLONEBP_ST_CLONE_OK]);
	cfg->clone_fail = atomic64_read(&g_cb_stat[CLONEBP_ST_CLONE_FAIL]);
	return 0;
}
int clonebp_set_timing(CLONEBP_TIMING_CONFIG *cfg)
{
	if (!cfg)
		return -EINVAL;
	g_cb_timing = *cfg;
	return 0;
}
int clonebp_get_timing(CLONEBP_TIMING_CONFIG *cfg)
{
	if (!cfg)
		return -EINVAL;
	*cfg = g_cb_timing;
	return 0;
}
void clonebp_get_diag(uint32_t *active, uint32_t *pages,
		      uint32_t *brk_hits, uint32_t *tlb_flush)
{
	int i;
	if (active) {
		*active = 0;
		for (i = 0; i < CB6_SLOTS; i++)
			if (g_slots[i].active)
				(*active)++;
	}
	if (pages) {
		*pages = 0;
		for (i = 0; i < CB6_PAGES; i++)
			if (g_pages[i].va)
				(*pages)++;
	}
	if (brk_hits)
		*brk_hits = (u32)atomic64_read(&g_cb_stat[CLONEBP_ST_BRK_HIT]);
	if (tlb_flush)
		*tlb_flush = (u32)atomic64_read(&g_cb_stat[CLONEBP_ST_TLB_FLUSH]);
}
void clonebp_fork_pause(struct mm_struct *mm) { }
void clonebp_fork_resume(struct mm_struct *mm) { }
void clonebp_release_mm(struct mm_struct *mm)
{
	if (mm && mm == g_tlbp_mm)
		clonebp_remove_all(mm);
}
int clonebp_module_init(void)
{
	int i;
	for (i = 0; i < CB6_SLOTS; i++)
		cb6_slot_reset(&g_slots[i]);
	cb6_clear_pages();
	return emo_vm_init();
}
void clonebp_module_exit(void)
{
	clonebp_remove_all(NULL);
	emo_vm_exit();
	if (g_tlbp_hooked) {
		wind_el0t_unregister("clonebp");
		g_tlbp_hooked = 0;
	}
}
