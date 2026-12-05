// SPDX-License-Identifier: GPL-2.0
/*
 * 克隆页断点 (Clone-Page Breakpoint) 实现
 * 同 VA 双物理页切换: 原始页只读不可执行, 影子页用户不可读可执行。
 * 不占用 BRP/WRP 硬件断点寄存器, 不改原始页字节。
 */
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
#include <linux/highmem.h>
#include <linux/uaccess.h>
#include <linux/delay.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/pid.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif
#include <asm/ptrace.h>
#include <linux/version.h>
#include <asm/pgalloc.h>
#include <asm/tlbflush.h>
#include <asm/ptrace.h>
#include <asm/insn.h>
#include <linux/ktime.h>
#include <asm/fpsimd.h>
#include <asm/sysreg.h>
#include "sym.h"
#include "memory.h"
#include "compat.h"

#include "clonebp.h"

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

static struct mm_struct *g_cb_mm;
/* P1-A: 显式跟踪 get_task_mm 的引用是否还在，避免 mm_users 双减 */
static bool g_cb_mm_ref_held;

static struct clonebp_point *g_cb_points;
static int g_cb_point_cnt;

static unsigned long cb_el0_addr;
static u32 cb_el0_orig_insn;
static bool cb_el0_inlined;

static inline void cb_stat_inc(int idx)
{
	if (idx >= 0 && idx < CLONEBP_ST_MAX)
		atomic64_inc(&g_cb_stat[idx]);
}

/* ============================================================
 * 一、页克隆与 PTE 切换
 * ============================================================ */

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
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return NULL;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return NULL;
	if (pmdp_out)
		*pmdp_out = pmd;
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0))
	return (pte_t *)pmd_page_vaddr(*pmd) + pte_index(addr);
#else
	return pte_offset_kernel(pmd, addr);
#endif
}

static struct page *cb_clone_page(struct page *orig, u32 offset, u32 imm,
				  const u8 *patch, u32 patch_len)
{
	struct page *shadow;
	void *dst, *src;

	shadow = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!shadow)
		return NULL;

	dst = cb_kmap(shadow);
	src = cb_kmap(orig);
	memcpy(dst, src, PAGE_SIZE);

	if (patch && patch_len) {
		memcpy((u8 *)dst + offset, patch, patch_len);
	} else {
		u32 insn = 0xD4200000u | ((imm & 0xFFFF) << 5);
		memcpy((u8 *)dst + offset, &insn, 4);
	}
	cb_kunmap(src);
	cb_kunmap(dst);
	cb_stat_inc(CLONEBP_ST_CLONE_OK);
	return shadow;
}

#define CLONEBP_STATE_ORIG    0
#define CLONEBP_STATE_SHADOW  1
#define CLONEBP_STATE_BAILOUT 2
#define CLONEBP_BAILOUT_MAX   16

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

static bool cb_page_switchable(struct mm_struct *mm, struct clonebp_page *cp,
			       const char **why)
{
	struct page *page;

	if (!mm || !cp || !cp->orig_page[0] || !cp->orig_pte) {
		*why = "no-orig-page";
		return false;
	}
	page = cp->orig_page[0];

	if (PageCompound(page)) {
		*why = "compound-page";
		return false;
	}
	*why = NULL;
	return true;
}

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

	cur = READ_ONCE(*ptep);
	if (pte_cont(cur)) {
		cb_stat_inc(CLONEBP_ST_CLONE_FAIL);
		if (printk_ratelimit())
			pr_warn("clonebp: 页 %llx 是折叠 PTE, 拒绝切换\n",
				(unsigned long long)cp->user_va);
		return -EOPNOTSUPP;
	}

	local_irq_save(flags);
	{
		pteval_t attr = cp->orig_pte & ~(pteval_t)KH_PTE_PA_MASK;

		if (to_shadow == CLONEBP_STATE_SHADOW) {
			pte = __pte(attr | PTE_AF | PTE_RDONLY |
				    KH_PHYS_TO_PTE(page_to_phys(cp->shadow_page)));
		} else if (to_shadow == CLONEBP_STATE_BAILOUT) {
			pte = __pte((attr & ~(pteval_t)PTE_UXN) | PTE_AF |
				    KH_PHYS_TO_PTE(page_to_phys(cp->orig_page[0])));
		} else {
			pte = __pte(attr | PTE_AF | PTE_UXN |
				    KH_PHYS_TO_PTE(page_to_phys(cp->orig_page[0])));
		}
	}
	WRITE_ONCE(*ptep, pte);
	local_irq_restore(flags);

	atomic_set(&cp->state, to_shadow);
	flush_tlb_page_range_local(mm, cp->user_va);
	if (mm == current->mm)
		local_flush_tlb_all();
	cb_stat_inc(CLONEBP_ST_TLB_FLUSH);
	return 0;
}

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
	if (!ret && mm == current->mm)
		local_flush_tlb_all();
	return ret;
}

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

/* 只在 g_cb_mm 上下文调用（cb_mem_abort_do / cb_page_get / cb_mprotect_pre）*/
static struct clonebp_page *cb_find_page(uint64_t page_base)
{
	int i;

	for (i = 0; i < g_cb_page_cnt; ++i) {
		if (g_cb_pages[i].inited && g_cb_pages[i].va_page == page_base)
			return &g_cb_pages[i];
	}
	return NULL;
}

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

/* P0-E: 入口检查 current->mm == g_cb_mm，避免误伤其它进程 */
static int cb_mem_abort_do(unsigned long far, unsigned int esr)
{
	unsigned long addr = far;
	struct clonebp_page *cp;

	if (!g_cb_mm || g_cb_point_cnt == 0)
		return 0;
	if (current->mm != g_cb_mm)
		return 0;

	cp = cb_find_page(addr & PAGE_MASK);
	if (!cp && !(cb_esr_is_iabt(esr) || cb_esr_is_dabt(esr)))
		return 0;

	if (cb_esr_is_iabt(esr)) {
		if (cp) {
			if (atomic_read(&cp->state) == CLONEBP_STATE_BAILOUT)
				return 0;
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
				return 0;
			}
			cb_stat_inc(CLONEBP_ST_IFAULT_IN);
			return 1;
		}
		return 0;
	}
	if (cb_esr_is_dabt(esr)) {
		if (cp && atomic_read(&cp->state) == CLONEBP_STATE_SHADOW) {
			if (cb_try_bailout(cp))
				return 1;
			if (cb_switch_page_raw(g_cb_mm, cp, CLONEBP_STATE_ORIG) < 0) {
				if (printk_ratelimit())
					pr_warn("[clonebp] DABT 切原始页失败 va=%llx state=%d\n",
						(unsigned long long)cp->user_va,
						atomic_read(&cp->state));
				return 0;
			}
			cb_stat_inc(CLONEBP_ST_DFAULT_IN);
			return 1;
		}
		return 0;
	}
	return 0;
}

/* P1-B: 只按 imm 匹配，不再要求 user_addr == pc（patch 场景兼容） */
static int cb_brk_do(struct pt_regs *regs)
{
	struct clonebp_point *pt;
	uint64_t pc = regs->pc;
	u32 insn = 0;
	u32 imm;
	int i;

	if (!g_cb_point_cnt || !g_cb_mm)
		return 0;
	if (current->mm != g_cb_mm)
		return 0;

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
				/* P2-B: x0..x28 可写；x29 帧指针、x30 返回地址
				 * 写进去必崩；sp 不在 regs[] 里，也不会写到 */
				if (rn >= 0 && rn <= 28)
					regs->regs[rn] = pt->reg_val[k];
				else if (rn <= 30 && !g_cb_reg_warned) {
					g_cb_reg_warned = true;
					pr_warn("[clonebp] 拒绝写 x%d: 只允许 x0..x28\n", rn);
				}
			}

			if (pt->freg_mask && g_wind_fp_writeback) {
				unsigned long fl;
				bool ok = true;

				preempt_disable();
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
							v64[1] = pt->freg_val64_hi[k];
							fallthrough;
						case FREG_WIDTH_D:
							v64[0] = pt->freg_val64[k];
							break;
						case FREG_WIDTH_S:
						default:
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

		regs->pc = pc + 4;
		return 1;
	}
	return 0;
}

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

/* P0-D: 检查 orig 是否为 PC 相对指令；跳板回放会算错偏移 */
static bool cb_replayable(u32 insn)
{
	if ((insn & 0x7C000000u) == 0x14000000u)	/* B / BL imm26 */
		return false;
	if ((insn & 0x7E000000u) == 0x34000000u)	/* CBZ / CBNZ imm19 */
		return false;
	if ((insn & 0x7E000000u) == 0x36000000u)	/* TBZ / TBNZ imm14 */
		return false;
	if ((insn & 0xFF000010u) == 0x54000000u)	/* B.cond imm19 */
		return false;
	if ((insn & 0x1F000000u) == 0x10000000u)	/* ADR / ADRP */
		return false;
	if ((insn & 0x3B000000u) == 0x18000000u)	/* LDR / PRFM 字面量 */
		return false;
	return true;
}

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

	if (kh_copy_from_kernel_nofault(&orig, (void *)addr, sizeof(orig))) {
		pr_err("[clonebp] 读 el0t_64_sync_handler 首指令失败\n");
		return -EFAULT;
	}
	if (!cb_replayable(orig)) {
		pr_err("[clonebp] el0t 首指令 %08x 是 PC 相对指令, 拒绝回放\n",
		       orig);
		return -EOPNOTSUPP;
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

	{
		u32 slots[2] = { orig, bjmp };

		r = wind_patch_kernel_text((unsigned long)&tramp[6],
					   slots, sizeof(slots));
		if (r)
			return r;
	}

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

static int cb_el0_sync_pre(struct kprobe *kpr, struct pt_regs *regs)
{
	unsigned long esr, far;
	struct pt_regs *uregs;
	int ret;

	if (READ_ONCE(g_wind_unloading))
		return 0;

	(void)kpr;
	uregs = (struct pt_regs *)regs->regs[0];
	if (!uregs || !user_mode(uregs))
		return 0;

	esr = read_sysreg(esr_el1);

	if (cb_esr_is_iabt(esr) || cb_esr_is_dabt(esr)) {
		far = read_sysreg(far_el1);
		ret = cb_mem_abort_do(far, (unsigned int)esr);
		if (ret) {
			regs->pc = regs->regs[30];
		}
		return ret;
	}
	if (cb_esr_is_brk(esr)) {
		ret = cb_brk_do(uregs);
		if (ret) {
			regs->pc = regs->regs[30];
		}
		return ret;
	}
	return 0;
}

static int cb_mprotect_pre(struct kprobe *kpr, struct pt_regs *regs)
{
	unsigned long start = regs->regs[0];
	unsigned long len   = regs->regs[1];
	unsigned long va;
	struct clonebp_page *cp;

	(void)kpr;
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!g_cb_mm || !g_cb_point_cnt || !start || !len)
		return 0;
	if (current->mm != g_cb_mm)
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

static int cb_mm_release_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct mm_struct *mm;

	if (READ_ONCE(g_wind_unloading))
		return 0;

	(void)p;
	mm = (struct mm_struct *)regs->regs[1];
	if (!mm)
		return 0;
	clonebp_release_mm(mm);
	return 0;
}

static struct kprobe cb_mm_release_kp = {
	.symbol_name = "mm_release",
	.pre_handler = cb_mm_release_pre,
};
static int cb_kp_mmrel_reg;

/*
 * P0-C: dup_mmap(struct mm_struct *mm, struct mm_struct *oldmm) —— fork 时
 * 复制父进程页表到子进程。pre 时把影子页切回原页，避免子进程继承 BRK。
 * 注意：pre/post 都是 kprobe 上下文（不可睡眠），所以 clonebp_fork_pause
 * 里不能取 mutex/mmap_lock。dup_mmap 本身已持 mmap_write_lock，页表遍历安全。
 */
static int cb_dup_mmap_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct mm_struct *oldmm = (struct mm_struct *)regs->regs[1];

	(void)p;
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (oldmm && oldmm == READ_ONCE(g_cb_mm))
		clonebp_fork_pause(oldmm);
	return 0;
}

static void cb_dup_mmap_post(struct kprobe *p, struct pt_regs *regs,
			     unsigned long flags)
{
	struct mm_struct *oldmm = (struct mm_struct *)regs->regs[1];

	(void)p;
	(void)flags;
	if (READ_ONCE(g_wind_unloading))
		return;
	if (oldmm && oldmm == READ_ONCE(g_cb_mm))
		clonebp_fork_resume(oldmm);
}

static struct kprobe cb_dup_mmap_kp = {
	.symbol_name = "dup_mmap",
	.pre_handler = cb_dup_mmap_pre,
	.post_handler = cb_dup_mmap_post,
};
static int cb_kp_dup_mmap_reg;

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

	if (!cb_kp_el0_sync_reg) {
		ret = register_kprobe(&cb_el0_sync_kp);
		if (ret < 0) {
			pr_warn("[clonebp] el0t_64_sync_handler kprobe 被黑名单挡住 %d, "
				"改用 inline hook\n", ret);
			ret = cb_el0_inline_install();
			if (ret < 0) {
				pr_err("[clonebp] inline hook 失败 %d\n", ret);
				return ret;
			}
		}
		cb_kp_el0_sync_reg = 1;
	}
	if (!cb_kp_mprot_reg) {
		ret = register_kprobe(&cb_mprotect_kp);
		if (ret < 0) {
			pr_warn("[clonebp] do_mprotect_pkey unavailable %d, "
				"mprotect 会暴露影子页\n", ret);
		} else {
			cb_kp_mprot_reg = 1;
		}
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
	if (!cb_kp_dup_mmap_reg) {
		ret = register_kprobe(&cb_dup_mmap_kp);
		if (ret < 0)
			pr_warn("[clonebp] dup_mmap 挂不上 %d, "
				"目标进程 fork 后子进程会收到 SIGTRAP\n", ret);
		else
			cb_kp_dup_mmap_reg = 1;
	}
	return 0;
}

static void cb_remove_hooks(void)
{
	if (cb_kp_dup_mmap_reg) {
		unregister_kprobe(&cb_dup_mmap_kp);
		cb_kp_dup_mmap_reg = 0;
	}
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

/* P0-B / P2-A: 拒绝 PageCompound，拒绝超长 patch */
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
	if (!orig || PageCompound(orig)) {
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
		mutex_unlock(&g_cb_lock);
		wind_mmput(mm);
		return -EBUSY;
	}
	g_cb_mm = mm;
	g_cb_mm_ref_held = true;

	for (i = 0; i < (int)count; ++i) {
		struct clonebp_point *pt;
		CLONEBP_POINT_CONFIG cfg;
		struct clonebp_page *cp;
		u32 offset;

		if (copy_from_user(&cfg, (const void __user *)uconf + i * sizeof(cfg), sizeof(cfg)))
			break;
		if (!cfg.addr)
			continue;
		/* P2-A: patch 超长拒绝 */
		if (cfg.patch_len > CLONEBP_PATCH_MAX) {
			pr_err("[clonebp] point %d patch_len=%u > %u, 拒绝\n",
			       i, cfg.patch_len, CLONEBP_PATCH_MAX);
			break;
		}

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
		g_cb_mm_ref_held = false;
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
	if (g_cb_mm_ref_held) {
		wind_mmput(mm);
		g_cb_mm_ref_held = false;
	}
	mutex_unlock(&g_cb_lock);
	cb_remove_hooks();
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

/* P2-C: fork_pause/resume 在 dup_mmap kprobe 上下文运行，不可取 mutex。
 * dup_mmap 已持 mmap_write_lock，页表遍历安全；g_cb_pages 数组的并发修改
 * （clonebp_remove_all）概率极低（fork 与 ioctl 不会同时发生），注释标注。 */
void clonebp_fork_pause(struct mm_struct *mm)
{
	int i;

	/* 单目标 mm 设计：g_cb_pages 里所有 inited 页都属于 g_cb_mm，
	 * 调用方已保证 mm == g_cb_mm，无需逐页比较 mm。 */
	for (i = 0; i < CB_MAX_PAGES_TOTAL; ++i) {
		if (g_cb_pages[i].inited)
			cb_restore_pte(mm, &g_cb_pages[i]);
	}
}

void clonebp_fork_resume(struct mm_struct *mm)
{
	int i;

	/* 同上：单目标 mm，无需逐页比较 mm */
	for (i = 0; i < CB_MAX_PAGES_TOTAL; ++i) {
		if (g_cb_pages[i].inited && g_cb_pages[i].shadow_page) {
			atomic_set(&g_cb_pages[i].state, -1);
			cb_switch_page(mm, &g_cb_pages[i], 1);
		}
	}
}

void clonebp_release_mm(struct mm_struct *mm)
{
	int i;

	if (!mm || READ_ONCE(g_cb_mm) != mm)
		return;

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
	/* P1-A: 显式判断再减 mm_users，避免重复释放 */
	if (g_cb_mm_ref_held) {
		g_cb_mm_ref_held = false;
		atomic_dec(&mm->mm_users);
	}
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
	g_cb_mm_ref_held = false;
	return 0;
}

void clonebp_module_exit(void)
{
	if (g_cb_mm)
		clonebp_remove_all(g_cb_mm);
	cb_remove_hooks();
	kfree(g_cb_points);
	g_cb_points = NULL;
}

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
	if (!mm) {
		put_task_struct(task);
		return -ESRCH;
	}
	wind_mmput(mm);

	ret = clonebp_set(task, points, count);
	put_task_struct(task);
	return ret;
}

int clonebp_set_record(uint32_t pid, uint32_t point_index,
		       const CLONEBP_POINT_CONFIG *cfg)
{
	struct clonebp_point *pt;
	int ret = 0;

	(void)pid;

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
	if (cfg->mode == 0xFFFFFFFFU)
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
	mutex_lock(&g_cb_lock);
	if (active) {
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

/* P0-A: 用独立 seen 计数，不碰 *count_out */
int clonebp_get_records(uint32_t point_index, uint32_t start,
			CLONEBP_RECORD *recs, uint32_t cap, uint32_t *count_out)
{
	u32 seen = 0, n = 0;
	int i;

	if (!recs || cap == 0 || !count_out)
		return -EINVAL;
	*count_out = 0;

	mutex_lock(&g_cb_lock);
	for (i = 0; i < CLONEBP_MAX_POINTS; ++i) {
		struct clonebp_point *pt = &g_cb_points[i];
		CLONEBP_RECORD r;

		if (!pt->user_addr)
			continue;
		if (point_index != (uint32_t)-1 && (uint32_t)i != point_index)
			continue;
		if (seen++ < start)
			continue;
		if (n >= cap)
			break;

		memset(&r, 0, sizeof(r));
		r.trigger_pc = pt->trigger_pc;
		r.hit_addr = pt->user_addr;
		r.hits = (uint32_t)pt->hits;
		recs[n++] = r;
	}
	mutex_unlock(&g_cb_lock);
	*count_out = n;
	return 0;
}