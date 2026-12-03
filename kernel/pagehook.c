// SPDX-License-Identifier: GPL-2.0
/*
 * pagehook.c — 页级执行补丁 hook (对齐 Satan 的 HOOK_MEMORY / SET_HOOK_VIEW)
 *
 * 同 VA 双物理页:
 *   原始页 = 用户可读, 不可执行 (UXN|PXN)
 *   影子页 = 已写入补丁字节, 可执行 (PX 放开)
 *
 * 执行流:
 *   CPU 取指命中原始页 -> IABT -> 切影子页 -> 重试取指 -> 跑补丁
 *   用户读取命中影子页 -> DABT -> 切原始页 -> 重试读取 -> 读到原字节
 *
 * 与 clonebp 的差别: 这里不写 BRK、不记录命中、不改写寄存器,
 * 只做「持续替换执行内容」。两者可同时存在, 各自按 page 命中分流。
 */
#include <linux/module.h>
#include <linux/kstrtox.h>

/* 由 entry.c 定义: 卸载中标志 */
extern bool g_wind_unloading;
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/spinlock.h>
#include <linux/highmem.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/pid.h>
#include <linux/pgtable.h>
#include <linux/version.h>
#include <linux/mutex.h>
#include <asm/pgtable.h>
#include <asm/pgalloc.h>
#include <asm/tlbflush.h>
#include <asm/ptrace.h>
#include <asm/sysreg.h>

#include "pagehook.h"
#include "comm.h"
#include "sym.h"
#include "memory.h"
#include "compat.h"

#if (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
#define ph_kmap(pg)      kmap_atomic(pg)
#define ph_kunmap(pg)    kunmap_atomic(pg)
#else
#define ph_kmap(pg)      kmap_local_page(pg)
#define ph_kunmap(pg)    kunmap_local(pg)
#endif

#define PH_MAX_PAGES       PH_MAX_POINTS
#define PH_STATE_ORIG      0
#define PH_STATE_SHADOW    1
#define PH_STATE_BAILOUT   2
#define PH_BAILOUT_MAX     16
#define PH_BAILOUT_WINDOW  (HZ / 4)

struct ph_page {
	struct mm_struct *mm;
	u64     va_page;
	struct page *orig_page;
	struct page *shadow_page;
	pteval_t orig_pte;
	int     inited;
	atomic_t state;
	atomic_t bailout_cnt;
	unsigned long bailout_last;
	u32     patch_len;
	atomic64_t ifault;
	atomic64_t dfault;
};

static DEFINE_MUTEX(g_ph_lock);
static struct ph_page g_ph_pages[PH_MAX_PAGES];
static int g_ph_page_cnt;
static struct mm_struct *g_ph_mm;

static unsigned long ph_el0_addr;
static u32 ph_el0_orig_insn;
static bool ph_el0_inlined;

static atomic64_t g_ph_ifault;
static atomic64_t g_ph_dfault;
static atomic64_t g_ph_switch;
static atomic64_t g_ph_view_orig;

extern char g_wind_diag_ph[192];

static inline int ph_esr_is_iabt(unsigned int esr)
{
	return ((esr >> 26) & 0x3F) == 0x21 || ((esr >> 26) & 0x3F) == 0x20;
}

static inline int ph_esr_is_dabt(unsigned int esr)
{
	unsigned int ec = (esr >> 26) & 0x3F;

	return ec == 0x24 || ec == 0x25;
}

static pte_t *ph_pte_get(struct mm_struct *mm, unsigned long addr)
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
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0))
	return (pte_t *)pmd_page_vaddr(*pmd) + pte_index(addr);
#else
	return pte_offset_kernel(pmd, addr);
#endif
}

static void ph_flush_va_local(unsigned long va)
{
	dsb(ishst);
	__tlbi(vaae1is, va >> PAGE_SHIFT);
	dsb(ish);
	isb();
}

static void ph_flush_page_local(struct mm_struct *mm, unsigned long va)
{
	int cpu;

	if (!mm)
		return;
	preempt_disable();
	cpu = smp_processor_id();
	if (mm_cpumask(mm) && cpumask_test_cpu(cpu, mm_cpumask(mm)))
		ph_flush_va_local(va);
	preempt_enable();
}

/*
 * arm64 的 flush_tlb_mm() 展开会调用 __mmu_notifier_arch_invalidate_secondary_tlbs，
 * 该符号没有 EXPORT_SYMBOL，模块链接时 modpost 直接报 undefined。
 * 退而求其次：本 CPU 全刷。异常路径每次触发都会 ph_flush_page_local + 本 CPU
 * 全刷，多核场景最坏情况是短暂读到旧映射，下次异常会纠正。
 */
static void ph_flush_tlb_mm_local(struct mm_struct *mm)
{
	(void)mm;
	local_flush_tlb_all();
}

/* P0-2: ph_find 带 mm 参数，多进程同 VA 不互相误伤 */
static struct ph_page *ph_find(struct mm_struct *mm, u64 page_base)
{
	int i;

	for (i = 0; i < g_ph_page_cnt; ++i) {
		struct ph_page *pp = &g_ph_pages[i];

		if (!pp->inited || pp->va_page != page_base)
			continue;
		if (mm && pp->mm != mm)
			continue;
		return pp;
	}
	return NULL;
}

/*
 * P0-6: ph_switch_raw 不再做本 CPU 全刷/全局刷，只做 per-VA 本 CPU 刷。
 * 异常路径可以安全调用；进程上下文路径由 ph_switch 额外 flush_tlb_mm。
 */
static int ph_switch_raw(struct mm_struct *mm, struct ph_page *pp, int to_shadow)
{
	pte_t *ptep;
	pte_t pte, cur;
	unsigned long flags;

	if (!mm || !pp || !pp->inited)
		return -EINVAL;
	if (atomic_read(&pp->state) == to_shadow)
		return 0;
	if (!pp->orig_page || !pp->orig_pte || PageCompound(pp->orig_page))
		return -EOPNOTSUPP;
	if (to_shadow == PH_STATE_SHADOW && !pp->shadow_page)
		return -ENODEV;

	ptep = ph_pte_get(mm, pp->va_page);
	if (!ptep) {
		if (printk_ratelimit())
			pr_warn("[pagehook] switch_raw: pte_get NULL va=%llx\n",
				(unsigned long long)pp->va_page);
		return -EFAULT;
	}

	cur = READ_ONCE(*ptep);
	if (pte_cont(cur)) {
		if (printk_ratelimit())
			pr_warn("[pagehook] switch_raw: pte_cont va=%llx\n",
				(unsigned long long)pp->va_page);
		return -EOPNOTSUPP;
	}

	local_irq_save(flags);
	{
		pteval_t attr = pp->orig_pte & ~(pteval_t)KH_PTE_PA_MASK;

		if (to_shadow == PH_STATE_SHADOW) {
			pte = __pte(attr | PTE_AF | PTE_RDONLY |
				    KH_PHYS_TO_PTE(page_to_phys(pp->shadow_page)));
		} else if (to_shadow == PH_STATE_BAILOUT) {
			pte = __pte((attr & ~(pteval_t)PTE_UXN) | PTE_AF |
				    KH_PHYS_TO_PTE(page_to_phys(pp->orig_page)));
		} else {
			pte = __pte(attr | PTE_AF | PTE_UXN |
				    KH_PHYS_TO_PTE(page_to_phys(pp->orig_page)));
		}
	}
	WRITE_ONCE(*ptep, pte);
	local_irq_restore(flags);

	atomic_set(&pp->state, to_shadow);
	ph_flush_page_local(mm, pp->va_page);
	atomic64_inc(&g_ph_switch);
	return 0;
}

/*
 * P0-6: 进程上下文调用，额外 flush_tlb_mm 让所有核丢旧 TLB。
 * 调用方保证可以在 mmap_read_lock 内 sleeping（flush_tlb_mm 会发 IPI 等）。
 */
static int ph_switch(struct mm_struct *mm, struct ph_page *pp, int to_shadow)
{
	int ret;

	if (!mm || !pp || !pp->inited)
		return -EINVAL;
	if (atomic_read(&pp->state) == to_shadow)
		return 0;

	mmap_read_lock(mm);
	ret = ph_switch_raw(mm, pp, to_shadow);
	if (!ret)
		ph_flush_tlb_mm_local(mm);        /* ← 原来 flush_tlb_mm(mm) */
	mmap_read_unlock(mm);
	return ret;
}

/*
 * P0-3 / P1-1: ph_restore_pte 由调用方持 mmap_lock（写锁场景用 write_lock，
 * 例外 mm_release 用 read_lock 足够）。本函数不写诊断（高频异常路径会覆盖
 * g_wind_diag_ph），诊断由 pagehook_remove / module_exit 在进程上下文写。
 */
static int ph_restore_pte(struct mm_struct *mm, struct ph_page *pp)
{
	pte_t *ptep;
	unsigned long flags;

	if (!mm || !pp || !pp->inited || !pp->orig_pte)
		return -EINVAL;
	ptep = ph_pte_get(mm, pp->va_page);
	if (!ptep)
		return -EFAULT;
	local_irq_save(flags);
	WRITE_ONCE(*ptep, __pte(pp->orig_pte));
	local_irq_restore(flags);
	atomic_set(&pp->state, PH_STATE_ORIG);
	ph_flush_page_local(mm, pp->va_page);
	return 0;
}

static int ph_try_bailout(struct ph_page *pp)
{
	unsigned long now = jiffies;

	if (time_after(now, pp->bailout_last + PH_BAILOUT_WINDOW))
		atomic_set(&pp->bailout_cnt, 0);
	pp->bailout_last = now;

	if (atomic_inc_return(&pp->bailout_cnt) <= PH_BAILOUT_MAX)
		return 0;

	if (atomic_read(&pp->state) != PH_STATE_BAILOUT) {
		ph_switch_raw(pp->mm, pp, PH_STATE_BAILOUT);
		if (printk_ratelimit())
			pr_warn("[pagehook] 页 %llx 异常环, 退到兜底态\n",
				(unsigned long long)pp->va_page);
	}
	return 1;
}

/* P0-2 / P1-2: 用 current->mm 和 pp->mm，不再硬编码 g_ph_mm */
static int ph_mem_abort_do(unsigned long far, unsigned int esr)
{
	struct ph_page *pp;

	if (!g_ph_mm || current->mm != g_ph_mm)
		return 0;

	pp = ph_find(current->mm, (u64)(far & PAGE_MASK));
	if (!pp)
		return 0;

	if (ph_esr_is_iabt(esr)) {
		if (atomic_read(&pp->state) == PH_STATE_BAILOUT)
			return 0;
		if (atomic_read(&pp->state) == PH_STATE_SHADOW) {
			ph_switch_raw(pp->mm, pp, PH_STATE_BAILOUT);
			return 1;
		}
		if (ph_try_bailout(pp))
			return 1;
		if (ph_switch_raw(pp->mm, pp, PH_STATE_SHADOW) < 0) {
			if (printk_ratelimit())
				pr_warn("[pagehook] IABT 切影子页失败 va=%llx state=%d\n",
					(unsigned long long)pp->va_page,
					atomic_read(&pp->state));
			return 0;
		}
		atomic64_inc(&pp->ifault);
		atomic64_inc(&g_ph_ifault);
		return 1;
	}

	if (ph_esr_is_dabt(esr)) {
		if (atomic_read(&pp->state) != PH_STATE_SHADOW)
			return 0;
		if (ph_try_bailout(pp))
			return 1;
		if (ph_switch_raw(pp->mm, pp, PH_STATE_ORIG) < 0) {
			if (printk_ratelimit())
				pr_warn("[pagehook] DABT 切原始页失败 va=%llx state=%d\n",
					(unsigned long long)pp->va_page,
					atomic_read(&pp->state));
			return 0;
		}
		atomic64_inc(&pp->dfault);
		atomic64_inc(&g_ph_dfault);
		atomic64_inc(&g_ph_view_orig);
		return 1;
	}

	return 0;
}

noinline int ph_el0_sync_core(struct pt_regs *uregs)
{
	unsigned long esr, far;

	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!g_ph_mm || g_ph_page_cnt == 0)
		return 0;
	if (!uregs || !user_mode(uregs))
		return 0;

	esr = read_sysreg(esr_el1);
	if (!ph_esr_is_iabt(esr) && !ph_esr_is_dabt(esr))
		return 0;

	far = read_sysreg(far_el1);
	return ph_mem_abort_do(far, (unsigned int)esr);
}

asm(
	".pushsection .text\n"
	".global ph_el0_tramp\n"
	".align 4\n"
	"ph_el0_tramp:\n"
	"mov x19, x0\n"
	"mov x20, x30\n"
	"bl ph_el0_sync_core\n"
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
extern void ph_el0_tramp(void);

static inline bool ph_b_imm26(unsigned long target, unsigned long insn_addr,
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

/* P0-5: 恢复被删的 PC 相对指令检查 */
static bool ph_replayable(u32 insn)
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

static int ph_el0_inline_install(void)
{
	unsigned long addr, after;
	u32 orig, bjmp, bentry;
	u32 *tramp = (u32 *)ph_el0_tramp;
	int r;

	if (ph_el0_inlined)
		return 0;

	addr = wind_kallsyms_lookup_name("el0t_64_sync_handler");
	if (!addr) {
		pr_err("[pagehook] kallsyms 查不到 el0t_64_sync_handler\n");
		return -ENOENT;
	}

	if (copy_from_kernel_nofault(&orig, (void *)addr, sizeof(orig))) {
		pr_err("[pagehook] 读 el0t_64_sync_handler 首指令失败\n");
		return -EFAULT;
	}
	if (!ph_replayable(orig)) {
		pr_err("[pagehook] el0t 首指令 %08x 是 PC 相对指令, 拒绝回放\n",
		       orig);
		return -EOPNOTSUPP;
	}

	after = addr + 4;
	if (!ph_b_imm26(after, (unsigned long)&tramp[7], &bjmp)) {
		pr_err("[pagehook] 跳板 -> 原函数+4 超出 ±128MB\n");
		return -ERANGE;
	}
	if (!ph_b_imm26((unsigned long)ph_el0_tramp, addr, &bentry)) {
		pr_err("[pagehook] 原函数 -> 跳板 超出 ±128MB\n");
		return -ERANGE;
	}

	{
		u32 slots[2] = { orig, bjmp };

		r = wind_patch_kernel_text((unsigned long)&tramp[6],
					   slots, sizeof(slots));
		if (r)
			return r;
	}

	ph_el0_orig_insn = orig;
	ph_el0_addr = addr;
	r = wind_patch_kernel_text(addr, &bentry, sizeof(bentry));
	if (r)
		return r;

	ph_el0_inlined = true;
	pr_err("[pagehook] inline hook ok: el0t=%lx orig=%08x bentry=%08x tramp=%lx\n",
		addr, orig, bentry, (unsigned long)ph_el0_tramp);
	return 0;
}

static void ph_el0_inline_uninstall(void)
{
	if (!ph_el0_inlined)
		return;
	if (ph_el0_addr && ph_el0_orig_insn)
		wind_patch_kernel_text(ph_el0_addr, &ph_el0_orig_insn,
				       sizeof(ph_el0_orig_insn));
	ph_el0_inlined = false;
	ph_el0_addr = 0;
	ph_el0_orig_insn = 0;
}

static unsigned long ph_probe_addr;
static u32 ph_probe_orig;
static int ph_probe_state;

asm(
	".pushsection .text\n"
	".global ph_probe_tramp\n"
	".align 4\n"
	"ph_probe_tramp:\n"
	".word 0x00000000\n"
	".word 0x14000000\n"
	".popsection\n"
);
extern u32 ph_probe_tramp[2];

static int ph_probe_install_asm(void)
{
	unsigned long addr, after;
	u32 orig, bjmp, bentry;
	int r;

	addr = wind_kallsyms_lookup_name("el0t_64_sync_handler");
	if (!addr) {
		pr_err("[pagehook] probe1: 查不到 el0t_64_sync_handler\n");
		return -ENOENT;
	}
	if (copy_from_kernel_nofault(&orig, (void *)addr, sizeof(orig))) {
		pr_err("[pagehook] probe1: 读首指令失败\n");
		return -EFAULT;
	}
	if (!ph_replayable(orig)) {
		pr_err("[pagehook] probe1: 首指令 %08x 是 PC 相对指令, 拒绝回放\n",
		       orig);
		return -EOPNOTSUPP;
	}

	after = addr + 4;
	if (!ph_b_imm26(after, (unsigned long)&ph_probe_tramp[1], &bjmp)) {
		pr_err("[pagehook] probe1: 跳板->原函数+4 超范围\n");
		return -ERANGE;
	}
	if (!ph_b_imm26((unsigned long)ph_probe_tramp, addr, &bentry)) {
		pr_err("[pagehook] probe1: 原函数->跳板 超范围\n");
		return -ERANGE;
	}

	{
		u32 slots[2] = { orig, bjmp };

		r = wind_patch_kernel_text((unsigned long)ph_probe_tramp,
					   slots, sizeof(slots));
		if (r) {
			pr_err("[pagehook] probe1: 跳板写失败 %d\n", r);
			return r;
		}
	}

	ph_probe_addr = addr;
	ph_probe_orig = orig;
	r = wind_patch_kernel_text(addr, &bentry, sizeof(bentry));
	if (r) {
		pr_err("[pagehook] probe1: el0t 写失败 %d\n", r);
		return r;
	}

	ph_probe_state = 1;
	pr_err("[pagehook] probe1 装好: el0t=%lx orig=%08x bentry=%08x tramp=%lx\n",
	       addr, orig, bentry, (unsigned long)ph_probe_tramp);
	return 0;
}

/* P1-4: ph_probe_set 加 g_ph_lock，和 pagehook_install 互斥 */
static int ph_probe_set(const char *val, const struct kernel_param *kp)
{
	int v = 0, r;

	r = kstrtoint(val, 0, &v);
	if (r)
		return r;
	if (v == 0)
		return 0;

	mutex_lock(&g_ph_lock);
	if (ph_probe_state || ph_el0_inlined) {
		mutex_unlock(&g_ph_lock);
		pr_err("[pagehook] probe: 已有 hook 在装 (state=%d inlined=%d)\n",
		       ph_probe_state, ph_el0_inlined);
		return -EBUSY;
	}

	if (v == 1) {
		r = ph_probe_install_asm();
	} else if (v == 2) {
		r = ph_el0_inline_install();
		if (!r) {
			ph_probe_state = 2;
			pr_err("[pagehook] probe2 装好 (SCS 安全跳板)\n");
		}
	} else if (v == 3) {
		r = ph_el0_inline_install();
		if (!r) {
			ph_el0_inline_uninstall();
			pr_err("[pagehook] probe3 装/摘往返完成, el0t 已复原\n");
		}
	} else {
		r = -EINVAL;
	}
	mutex_unlock(&g_ph_lock);
	return r;
}

static int ph_probe_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%d\n", ph_probe_state);
}

static const struct kernel_param_ops ph_probe_ops = {
	.set = ph_probe_set,
	.get = ph_probe_get,
};
module_param_cb(ph_probe, &ph_probe_ops, NULL, 0644);
MODULE_PARM_DESC(ph_probe, "1=纯asm跳板 2=SCS安全跳板 3=装后摘除");

/*
 * kprobe el0t 兜底：在 BRK 上下文读 ESR_EL1 会拿到 BRK 的编码
 * (EC=0x3C)，ph_esr_is_iabt/dabt 恒 false，本路径实际上不会处理用户
 * 异常。保留作为“聊胜于无”的兜底，并在装载时打印告警。
 */
static int ph_el0_sync_pre(struct kprobe *kpr, struct pt_regs *regs)
{
	unsigned long esr, far;
	struct pt_regs *uregs;
	int ret;

	if (READ_ONCE(g_wind_unloading))
		return 0;

	(void)kpr;
	if (!g_ph_mm || g_ph_page_cnt == 0)
		return 0;

	uregs = (struct pt_regs *)regs->regs[0];
	if (!uregs || !user_mode(uregs))
		return 0;

	esr = read_sysreg(esr_el1);
	if (!ph_esr_is_iabt(esr) && !ph_esr_is_dabt(esr))
		return 0;

	far = read_sysreg(far_el1);
	ret = ph_mem_abort_do(far, (unsigned int)esr);
	if (ret) {
		regs->pc = regs->regs[30];
	}
	return ret;
}

/* P0-2 / P0-3: ph_mprotect_pre 里 mprotect 已持 mmap_write_lock，
 * ph_restore_pte 直接调，不重复加锁；mprotect 自身会做后续 TLB flush。
 *
 * [FIX] 原代码只 restore state==SHADOW 的页；set_view(DATA) 已改用
 * PH_STATE_BAILOUT（原页 + UXN=0），BAILOUT 下的 PTE 也不是 orig_pte，
 * 若 mprotect 时漏掉，会基于被改过的 PTE 重新推导权限，把原页的
 * 可执行性/可写性算错。故这里改为「非 ORIG 一律还原」。 */
static int ph_mprotect_pre(struct kprobe *kpr, struct pt_regs *regs)
{
	unsigned long start, len, va;
	struct ph_page *pp;

	if (READ_ONCE(g_wind_unloading))
		return 0;

	(void)kpr;
	if (!g_ph_mm || g_ph_page_cnt == 0)
		return 0;

	start = regs->regs[0];
	len   = regs->regs[1];
	if (!len)
		return 0;

	for (va = start & PAGE_MASK; va < start + len; va += PAGE_SIZE) {
		pp = ph_find(current->mm, (u64)va);
		if (!pp || !pp->inited)
			continue;
		/* [FIX] SHADOW 与 BAILOUT 都要还原，见函数头说明 */
		if (atomic_read(&pp->state) != PH_STATE_ORIG)
			ph_restore_pte(pp->mm, pp);
	}
	return 0;
}

/* P0-2 / P0-3 / P1-3: mmput 入口 mm_users 还没减，mmget_not_zero 安全；
 * 持 mmap_read_lock 调 ph_restore_pte；mm 即将销毁 flush 无意义。
 *
 * [FIX] 同 ph_mprotect_pre：BAILOUT 也需还原，否则进程退出前 PTE 会
 * 以「原页 + UXN=0」的临时态残留在已死的 mm 里。 */
static int ph_mm_release_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct mm_struct *mm = (struct mm_struct *)regs->regs[0];
	int i;

	(void)p;
	if (!mm || mm != g_ph_mm)
		return 0;
	if (!mmget_not_zero(mm))
		return 0;

	mmap_read_lock(mm);
	for (i = 0; i < g_ph_page_cnt; ++i) {
		struct ph_page *pp = &g_ph_pages[i];

		if (!pp->inited)
			continue;
		/* [FIX] SHADOW 与 BAILOUT 都要还原 */
		if (atomic_read(&pp->state) != PH_STATE_ORIG)
			ph_restore_pte(mm, pp);
	}
	mmap_read_unlock(mm);
	mmput(mm);
	return 0;
}

static struct kprobe ph_el0_sync_kp = {
	.symbol_name = "el0t_64_sync_handler",
};
static struct kprobe ph_mprotect_kp = {
	.symbol_name = "do_mprotect_pkey",
};
static struct kprobe ph_mm_release_kp = {
	.symbol_name = "mmput",
};

static int ph_kp_el0_reg;
static int ph_kp_mprot_reg;
static int ph_kp_mmrel_reg;

/* P0-1 / P0-4 / P2-2: inline 优先、kprobe 兜底；调用方已持 g_ph_lock */
static int ph_install_hooks(void)
{
	int ret;

	if (!ph_el0_inlined) {
		ret = ph_el0_inline_install();
		if (ret) {
			pr_warn("[pagehook] inline el0t 失败 %d, 尝试 kprobe 兜底\n",
				ret);
			if (!ph_kp_el0_reg) {
				ph_el0_sync_kp.pre_handler = ph_el0_sync_pre;
				ret = register_kprobe(&ph_el0_sync_kp);
				if (ret) {
					pr_err("[pagehook] el0t hook 全失败 %d\n", ret);
					return ret;
				}
				ph_kp_el0_reg = 1;
				pr_warn("[pagehook] el0t 退到 kprobe 路径，ESR 读取可能失效\n");
			}
		} else if (ph_probe_state == 0) {
			ph_probe_state = 2;
		}
	}

	if (!ph_kp_mprot_reg) {
		ph_mprotect_kp.pre_handler = ph_mprotect_pre;
		ret = register_kprobe(&ph_mprotect_kp);
		if (ret == 0)
			ph_kp_mprot_reg = 1;
		else
			pr_warn("[pagehook] do_mprotect_pkey probe failed: %d\n",
				ret);
	}

	if (!ph_kp_mmrel_reg) {
		ph_mm_release_kp.pre_handler = ph_mm_release_pre;
		ret = register_kprobe(&ph_mm_release_kp);
		if (ret == 0)
			ph_kp_mmrel_reg = 1;
		else
			pr_warn("[pagehook] mmput probe failed: %d\n", ret);
	}

	return 0;
}

static void ph_remove_hooks(void)
{
	if (ph_kp_mmrel_reg) {
		unregister_kprobe(&ph_mm_release_kp);
		ph_kp_mmrel_reg = 0;
	}
	if (ph_kp_mprot_reg) {
		unregister_kprobe(&ph_mprotect_kp);
		ph_kp_mprot_reg = 0;
	}

	if (ph_kp_el0_reg) {
		unregister_kprobe(&ph_el0_sync_kp);
		ph_kp_el0_reg = 0;
	}

	if (ph_el0_inlined) {
		ph_el0_inline_uninstall();
		if (ph_probe_state == 2)
			ph_probe_state = 0;
	}

	if (ph_probe_state == 1) {
		if (ph_probe_addr && ph_probe_orig)
			wind_patch_kernel_text(ph_probe_addr, &ph_probe_orig,
					       sizeof(ph_probe_orig));
		ph_probe_addr = 0;
		ph_probe_orig = 0;
		ph_probe_state = 0;
	}
}

int pagehook_install(struct mm_struct *mm, u64 addr, const u8 *patch, u32 patch_len)
{
	struct ph_page *pp = NULL;
	struct page *opage;
	pte_t *ptep;
	pte_t pte;
	void *dst, *src;
	u64 page = addr & PAGE_MASK;
	u32 off = addr & ~PAGE_MASK;
	int i, ret = 0;
	struct page *spage;

	if (!mm || !patch || !patch_len || patch_len > PH_PATCH_MAX)
		return -EINVAL;
	if (off + patch_len > PAGE_SIZE)
		return -EINVAL;

	mutex_lock(&g_ph_lock);

	/* probe1 占用 el0t 首指令（是 B 指令），inline 会拒绝回放；
	 * probe1 只能 module remove 清理，明确告知用户 */
	if (ph_probe_state == 1) {
		mutex_unlock(&g_ph_lock);
		pr_err("[pagehook] probe1 占用 el0t, 需 module remove 后重新加载\n");
		return -EBUSY;
	}

	/* P0-4: 挪进 mutex 内，避免并发首次安装双 patch */
	if (!ph_el0_inlined && !ph_kp_el0_reg) {
		ret = ph_install_hooks();
		if (ret) {
			mutex_unlock(&g_ph_lock);
			return ret;
		}
	}

	if (ph_find(mm, page)) {
		mutex_unlock(&g_ph_lock);
		pagehook_remove(mm, addr);
		mutex_lock(&g_ph_lock);
	}

	for (i = 0; i < PH_MAX_PAGES; ++i) {
		if (!g_ph_pages[i].inited) {
			pp = &g_ph_pages[i];
			break;
		}
	}
	if (!pp) {
		ret = -ENOSPC;
		goto out;
	}

	mmap_read_lock(mm);
	ptep = ph_pte_get(mm, page);
	if (!ptep || !pte_present(*ptep)) {
		mmap_read_unlock(mm);
		ret = -EFAULT;
		goto out;
	}
	pte = *ptep;
	if (pte_cont(pte)) {
		mmap_read_unlock(mm);
		ret = -EOPNOTSUPP;
		goto out;
	}
	opage = pfn_to_page(pte_pfn(pte));
	if (!opage || PageCompound(opage)) {
		mmap_read_unlock(mm);
		ret = -EOPNOTSUPP;
		goto out;
	}
	get_page(opage);
	spage = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!spage) {
		mmap_read_unlock(mm);
		put_page(opage);
		ret = -ENOMEM;
		goto out;
	}
	dst = ph_kmap(spage);
	src = ph_kmap(opage);
	memcpy(dst, src, PAGE_SIZE);
	memcpy((u8 *)dst + off, patch, patch_len);
	ph_kunmap(src);
	ph_kunmap(dst);
	mmap_read_unlock(mm);

	pp->mm = mm;
	pp->va_page = page;
	pp->orig_page = opage;
	pp->shadow_page = spage;
	pp->orig_pte = pte_val(pte);
	pp->patch_len = patch_len;
	atomic_set(&pp->state, PH_STATE_ORIG);
	atomic_set(&pp->bailout_cnt, 0);
	pp->bailout_last = 0;
	atomic64_set(&pp->ifault, 0);
	atomic64_set(&pp->dfault, 0);
	pp->inited = 1;

	if (!g_ph_mm)
		g_ph_mm = mm;
	if (i >= g_ph_page_cnt)
		g_ph_page_cnt = i + 1;

	ret = ph_switch(mm, pp, PH_STATE_SHADOW);
	if (ret) {
		put_page(spage);
		put_page(opage);
		memset(pp, 0, sizeof(*pp));
		if (g_ph_page_cnt == i + 1)
			g_ph_page_cnt = i;
		if (g_ph_page_cnt <= 0) {
			g_ph_page_cnt = 0;
			g_ph_mm = NULL;
		}
		pr_err("[pagehook] install va=%llx 切影子页失败 %d\n",
		       (unsigned long long)addr, ret);
		goto out;
	}

	pr_err("[pagehook] install va=%llx len=%u switch=ok\n",
		(unsigned long long)addr, patch_len);
out:
	mutex_unlock(&g_ph_lock);
	return ret;
}

/* P0-3: 走 mmap_write_lock 包 ph_restore_pte + flush_tlb_mm。
 * P1-1: 诊断在进程上下文（此处）写，避免异常路径覆盖。 */
int pagehook_remove(struct mm_struct *mm, u64 addr)
{
	struct ph_page *pp;
	u64 page = addr & PAGE_MASK;
	int i, rr = 0;
	pte_t *ptep;
	pteval_t old_v = 0, after_v = 0;

	if (!mm)
		return -EINVAL;

	mutex_lock(&g_ph_lock);
	pp = ph_find(mm, page);
	if (!pp) {
		mutex_unlock(&g_ph_lock);
		return -ENOENT;
	}

	mmap_write_lock(mm);
    ptep = ph_pte_get(mm, page);
    if (ptep)
    	old_v = pte_val(READ_ONCE(*ptep));
    rr = ph_restore_pte(mm, pp);
    if (!rr) {
    	ph_flush_tlb_mm_local(mm);        /* ← 原来 flush_tlb_mm(mm) */
    	if (ptep)
    		after_v = pte_val(READ_ONCE(*ptep));
    	snprintf(g_wind_diag_ph, sizeof(g_wind_diag_ph),
    		 "rr=0 va=%llx cur=%llx orig=%llx after=%llx match=%d",
    		 (unsigned long long)pp->va_page,
    		 (unsigned long long)old_v,
    		 (unsigned long long)pp->orig_pte,
    		 (unsigned long long)after_v,
    		 after_v == pp->orig_pte);
    }
    mmap_write_unlock(mm);

	if (rr) {
		pr_err("[pagehook] remove va=%llx restore 失败 %d\n",
		       (unsigned long long)pp->va_page, rr);
		mutex_unlock(&g_ph_lock);
		return rr;
	}

	if (pp->shadow_page)
		put_page(pp->shadow_page);
	if (pp->orig_page)
		put_page(pp->orig_page);

	memset(pp, 0, sizeof(*pp));

	for (i = g_ph_page_cnt - 1; i >= 0; --i) {
		if (g_ph_pages[i].inited)
			break;
	}
	g_ph_page_cnt = i + 1;
	if (g_ph_page_cnt <= 0) {
		g_ph_page_cnt = 0;
		g_ph_mm = NULL;
	}
	mutex_unlock(&g_ph_lock);

	if (g_ph_page_cnt == 0)
		ph_remove_hooks();
	return 0;
}

/*
 * [FIX] 数据视角 = 「读原字节 + 执行原代码」。
 *
 * 原实现切 PH_STATE_ORIG（原页 + UXN=1）:
 *   - 读: 走原页, 读到原字节 ✓
 *   - 执行: 走原页, UXN=1 -> IABT ->
 *           ph_mem_abort_do 的 IABT 分支会 ph_switch_raw(SHADOW),
 *           于是数据视角被"执行一次"立即破坏, 表现为
 *           "数据视角下执行仍走补丁" (用户报告的现象)。
 *
 * PH_STATE_BAILOUT 恰好是「原页 + UXN=0」:
 *   - 读: 走原页, 读到原字节 ✓
 *   - 执行: 走原页, UXN=0, 直接执行原始指令, 不触发 IABT ✓
 *   且 ph_mem_abort_do 的 IABT 分支对 BAILOUT 直接 return 0,
 *   状态不会被切回 SHADOW, 视角稳定。
 */
int pagehook_set_view(struct mm_struct *mm, u64 addr, u32 view)
{
	struct ph_page *pp;
	u64 page = addr & PAGE_MASK;
	int ret;

	if (!mm)
		return -EINVAL;
	if (view != PH_VIEW_DATA)
		return -EINVAL;

	mutex_lock(&g_ph_lock);
	pp = ph_find(mm, page);
	if (!pp) {
		mutex_unlock(&g_ph_lock);
		return -ENOENT;
	}
	ret = ph_switch(mm, pp, PH_STATE_BAILOUT);   /* [FIX] 原为 PH_STATE_ORIG */
	if (ret == 0) {
		atomic64_inc(&g_ph_view_orig);
		snprintf(g_wind_diag_ph, sizeof(g_wind_diag_ph),
			 "view=DATA va=%llx state=%d",
			 (unsigned long long)pp->va_page,
			 atomic_read(&pp->state));
	}
	mutex_unlock(&g_ph_lock);
	return ret;
}

void pagehook_get_stat(PAGEHOOK_STAT *out)
{
	int i;

	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->page_cnt = g_ph_page_cnt;
	out->ifault = (u64)atomic64_read(&g_ph_ifault);
	out->dfault = (u64)atomic64_read(&g_ph_dfault);
	out->switch_cnt = (u64)atomic64_read(&g_ph_switch);
	out->view_orig = (u64)atomic64_read(&g_ph_view_orig);
	for (i = 0; i < g_ph_page_cnt; ++i) {
		if (!g_ph_pages[i].inited)
			continue;
		out->pages[out->page_cnt_used].va = g_ph_pages[i].va_page;
		out->pages[out->page_cnt_used].state = atomic_read(&g_ph_pages[i].state);
		out->pages[out->page_cnt_used].ifault =
			(u64)atomic64_read(&g_ph_pages[i].ifault);
		out->pages[out->page_cnt_used].dfault =
			(u64)atomic64_read(&g_ph_pages[i].dfault);
		if (++out->page_cnt_used >= PAGEHOOK_STAT_MAX_PAGES)
			break;
	}
}

/* P1-3: mmget_not_zero 保护悬空 mm；持 g_ph_lock 防并发 */
void pagehook_module_exit(void)
{
	int i;

	mutex_lock(&g_ph_lock);
	for (i = 0; i < g_ph_page_cnt; ++i) {
		struct ph_page *pp = &g_ph_pages[i];

		if (!pp->inited)
			continue;
		if (pp->mm && mmget_not_zero(pp->mm)) {
        	mmap_write_lock(pp->mm);
        	ph_restore_pte(pp->mm, pp);
        	ph_flush_tlb_mm_local(pp->mm);    /* ← 原来 flush_tlb_mm(pp->mm) */
        	mmap_write_unlock(pp->mm);
        	mmput(pp->mm);
        }
		if (pp->shadow_page)
			put_page(pp->shadow_page);
		if (pp->orig_page)
			put_page(pp->orig_page);
		memset(pp, 0, sizeof(*pp));
	}
	g_ph_page_cnt = 0;
	g_ph_mm = NULL;
	mutex_unlock(&g_ph_lock);
	ph_remove_hooks();
}

int pagehook_module_init(void)
{
	memset(g_ph_pages, 0, sizeof(g_ph_pages));
	g_ph_page_cnt = 0;
	g_ph_mm = NULL;
	return 0;
}