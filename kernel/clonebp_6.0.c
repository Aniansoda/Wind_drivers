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
static pte_t *cb6_ptep(struct mm_struct *mm, unsigned long va)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	if (!mm || !mm->pgd)
		return NULL;
	pgd = pgd_offset(mm, va);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || pud_bad(*pud))
		return NULL;
#if CONFIG_PGTABLE_LEVELS > 3
	pmd = pmd_offset(pud, va);
#else
	pmd = (pmd_t *)pud;
#endif
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return NULL;
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0))
	return (pte_t *)pmd_page_vaddr(*pmd) + pte_index(va);
#else
	return pte_offset_map(pmd, va);
#endif
}
static inline u64 cb6_pte_read(pte_t *ptep)
{
	return (u64)READ_ONCE(*(unsigned long long *)ptep);
}
static void cb6_flush_va(unsigned long va)
{
	dsb(ishst);
	asm volatile("tlbi vaale1is, %0" :: "r" (va >> 12) : "memory");
	dsb(ish);
	isb();
}
static int cb6_write_pte(struct mm_struct *mm, unsigned long va, u64 val)
{
	struct vm_area_struct *vma;
	pte_t *ptep;
	u64 new;
	if (!mm)
		return -EINVAL;
	vma = find_vma(mm, va);
	if (!vma || vma->vm_start > va)
		return -EFAULT;
	ptep = cb6_ptep(mm, va);
	if (!ptep)
		return -EFAULT;
	new = val & ~CB6_PTE_CONT;
	WRITE_ONCE(*(unsigned long long *)ptep, new);
	pte_unmap(ptep);
	if ((new & (CB6_PTE_UXN | (1ULL << 6) | 1ULL)) ==
	    (CB6_PTE_UXN | 1ULL)) {
		dsb(ishst);
		isb();
	}
	cb6_flush_va(va);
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
	pte_t *ptep;
	u64 pte;
	if (!mm || !pg)
		return false;
	ptep = cb6_ptep(mm, pg->va);
	if (!ptep)
		return false;
	pte = cb6_pte_read(ptep);
	pte_unmap(ptep);
	if (!(pte & 1))
		return false;
	if ((pte & CB6_PTE_UXN) != CB6_PTE_UXN)
		return false;
	if ((pte & KH_PTE_PA_MASK) != (pg->orig_pte & KH_PTE_PA_MASK))
		return false;
	return true;
}
int tlbp_rearm_index(uint32_t pid, uint32_t index)
{
	struct cb6_page *pg;
	struct cb6_slot *slot;
	struct mm_struct *mm;
	unsigned long va, flags;
	pte_t *ptep;
	u64 pte;
	int ret = 0;
	spin_lock_irqsave(&g_tlbp_lock, flags);
	if (index >= CB6_SLOTS) {
		ret = -EINVAL;
		goto out;
	}
	slot = &g_slots[index];
	if (!slot->active || (pid && slot->pid != pid)) {
		ret = -ENOENT;
		goto out;
	}
	mm = g_tlbp_mm;
	if (!mm) {
		ret = -ENOENT;
		goto out;
	}
	va = slot->page & CB6_VA_MASK;
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	kh_mmap_read_lock(mm);
	spin_lock_irqsave(&g_tlbp_lock, flags);
	pg = cb6_find_page(va);
	if (!pg) {
		pg = cb6_find_free_page();
		if (!pg) {
			ret = -ENOSPC;
			goto out_unlock;
		}
		pg->va = va;
	}
	ptep = cb6_ptep(mm, va);
	if (!ptep) {
		ret = -EFAULT;
		goto out_unlock;
	}
	pte = cb6_pte_read(ptep);
	pte_unmap(ptep);
	if (!(pte & 1)) {
		ret = -EFAULT;
		goto out_unlock;
	}
	if (pte & CB6_PTE_UXN) {
		ret = -EACCES;
		goto out_unlock;
	}
	pg->orig_pte = pte;
	ret = cb6_write_pte(mm, va, pte | CB6_PTE_UXN);
	if (ret)
		goto out_unlock;
	pg->active = 1;
out_unlock:
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
	kh_mmap_read_unlock(mm);
	return ret;
out:
	spin_unlock_irqrestore(&g_tlbp_lock, flags);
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
	u64 esr, pc, page;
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
	spin_lock_irqsave(&g_tlbp_lock, flags);
	cb6_write_pte(mm, pg->va, pg->orig_pte);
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
	if (!addr || addr & 3)
		return -EINVAL;
	if (addr >= mm->task_size)
		return -EFAULT;
	slot = cb6_slot_get(pid, insn, &is_new);
	if (!slot)
		return -ENOSPC;
	if (!is_new && slot->active)
		return -EEXIST;
	if (is_new)
		cb6_slot_reset(slot);
	slot->pid = pid;
	slot->insn = insn;
	slot->page = insn & CB6_VA_MASK;
	slot->active = 1;
	if (cb6_find_page(insn & CB6_VA_MASK))
		return 0;
	ret = tlbp_rearm_index(0, (u32)(slot - g_slots));
	if (ret)
		slot->active = 0;
	return ret;
}
int clonebp_set_pid(uint32_t pid_arg, const void __user *ureq)
{
	CLONEBP_SET_REQUEST req;
	CLONEBP_POINT_CONFIG *points;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	struct mm_struct *old_mm = NULL;
	int i, ret = 0;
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
		/* 换目标进程: 旧 mm 必须真正放手, 否则 cb6_ptep 会拿旧地址
		 * 空间去查新进程的页面, 一律返回 -EFAULT (第二次 SET 必失败) */
		cb6_drop_all_pages();
		if (g_tlbp_hooked) {
			wind_el0t_unregister("clonebp");
			g_tlbp_hooked = 0;
		}
		cb6_clear_monitors();
		/* 旧 mm 的槽表一并作废, 否则反复换目标会把 16 个槽占满 */
		for (i = 0; i < CB6_SLOTS; i++)
			cb6_slot_reset(&g_slots[i]);
		old_mm = g_tlbp_mm;
		g_tlbp_mm = NULL;
	}
	if (!g_tlbp_mm)
		g_tlbp_mm = mm;
	else
		mmput(mm);
	for (i = 0; i < req.point_count; i++) {
		ret = cb6_add_one(g_tlbp_mm, pid_arg, &points[i]);
		if (ret)
			break;
	}
	if (!ret && !g_tlbp_hooked) {
		if (wind_el0t_register("clonebp", cb_el0_sync_core) == 0)
			g_tlbp_hooked = 1;
		else
			ret = -ENODEV;
	}
out_free:
	mutex_unlock(&g_tlbp_mutex);
	kfree(points);
	if (old_mm)
		mmput(old_mm);
	return ret;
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
	struct mm_struct *old = NULL;
	int i;
	mutex_lock(&g_tlbp_mutex);
	cb6_drop_all_pages();
	if (g_tlbp_hooked) {
		wind_el0t_unregister("clonebp");
		g_tlbp_hooked = 0;
	}
	cb6_clear_monitors();
	/* 显式 REMOVE / 卸载模块: 连同 mm 引用一起放掉, 否则下次 SET
	 * 会继续用这块已经失效的地址空间 */
	if (!mm || mm == g_tlbp_mm) {
		for (i = 0; i < CB6_SLOTS; i++)
			cb6_slot_reset(&g_slots[i]);
		old = g_tlbp_mm;
		g_tlbp_mm = NULL;
	}
	mutex_unlock(&g_tlbp_mutex);
	if (old)
		mmput(old);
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
