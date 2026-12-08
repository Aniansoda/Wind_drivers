#include <linux/module.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/kstrtox.h>
#else
#include <linux/kernel.h>
#endif
extern bool g_wind_unloading;
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
/* 4.9 没有 linux/sched/mm.h（4.11 才拆出去），统一用版本宏兜住 */
#include <linux/version.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0))
#include <linux/sched/mm.h>
#endif
#include <linux/sched/task.h>
#include <linux/spinlock.h>
#include <linux/highmem.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/pid.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif
#include <linux/version.h>
#include <linux/mutex.h>
#include <asm/pgalloc.h>
#include <asm/tlbflush.h>
#include <asm/ptrace.h>
#include <asm/sysreg.h>
#include "pagehook.h"
#include "comm.h"
#include "sym.h"
#include "memory.h"
#include "compat.h"
#include "el0t.h"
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
static atomic64_t g_ph_ifault;
static atomic64_t g_ph_dfault;
static atomic64_t g_ph_switch;
static atomic64_t g_ph_view_orig;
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
bool pagehook_page_armed(u64 addr)
{
	u64 page = addr & PAGE_MASK;
	int i;

	for (i = 0; i < g_ph_page_cnt; ++i)
		if (g_ph_pages[i].inited && g_ph_pages[i].va_page == page)
			return true;
	return false;
}
static struct ph_page *ph_find(u64 page_base)
{
	int i;
	for (i = 0; i < g_ph_page_cnt; ++i) {
		if (g_ph_pages[i].inited && g_ph_pages[i].va_page == page_base)
			return &g_ph_pages[i];
	}
	return NULL;
}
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
	if (mm == current->mm)
		local_flush_tlb_all();
	atomic64_inc(&g_ph_switch);
	return 0;
}
static int ph_switch(struct mm_struct *mm, struct ph_page *pp, int to_shadow)
{
	int ret;
	if (!mm || !pp || !pp->inited)
		return -EINVAL;
	if (atomic_read(&pp->state) == to_shadow)
		return 0;
	mmap_read_lock(mm);
	ret = ph_switch_raw(mm, pp, to_shadow);
	mmap_read_unlock(mm);
	if (!ret && mm == current->mm)
		local_flush_tlb_all();
	return ret;
}
extern char g_wind_diag_ph[192];
static int ph_restore_pte(struct mm_struct *mm, struct ph_page *pp)
{
	pte_t *ptep;
	unsigned long flags;
	pteval_t old, after;
	if (!mm || !pp || !pp->inited || !pp->orig_pte) {
		snprintf(g_wind_diag_ph, sizeof(g_wind_diag_ph),
			 "rr=-EINVAL mm=%px pp=%px inited=%d orig=%llx",
			 mm, pp, pp ? pp->inited : -1,
			 pp ? (unsigned long long)pp->orig_pte : 0ULL);
		return -EINVAL;
	}
	ptep = ph_pte_get(mm, pp->va_page);
	if (!ptep) {
		snprintf(g_wind_diag_ph, sizeof(g_wind_diag_ph),
			 "rr=-EFAULT va=%llx pte_get NULL",
			 (unsigned long long)pp->va_page);
		return -EFAULT;
	}
	old = pte_val(READ_ONCE(*ptep));
	local_irq_save(flags);
	WRITE_ONCE(*ptep, __pte(pp->orig_pte));
	local_irq_restore(flags);
	atomic_set(&pp->state, PH_STATE_ORIG);
	ph_flush_page_local(mm, pp->va_page);
	if (mm == current->mm)
		local_flush_tlb_all();
	after = pte_val(READ_ONCE(*ptep));
	snprintf(g_wind_diag_ph, sizeof(g_wind_diag_ph),
		 "rr=0 va=%llx cur=%llx orig=%llx after=%llx match=%d",
		 (unsigned long long)pp->va_page,
		 (unsigned long long)old,
		 (unsigned long long)pp->orig_pte,
		 (unsigned long long)after,
		 after == pp->orig_pte);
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
static int ph_mem_abort_do(unsigned long far, unsigned int esr)
{
	struct ph_page *pp = ph_find((u64)(far & PAGE_MASK));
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
	if (kh_copy_from_kernel_nofault(&orig, (void *)addr, sizeof(orig))) {
		pr_err("[pagehook] probe1: 读首指令失败\n");
		return -EFAULT;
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
static int ph_probe_set(const char *val, const struct kernel_param *kp)
{
	int v = 0, r;
	r = kstrtoint(val, 0, &v);
	if (r)
		return r;
	if (v == 0)
		return 0;
	if (ph_probe_state || wind_el0t_installed()) {
		pr_err("[pagehook] probe: 已有 hook 在装 (state=%d shared=%d)\n",
		       ph_probe_state, wind_el0t_installed() ? 1 : 0);
		return -EBUSY;
	}
	if (v == 1) {
		r = ph_probe_install_asm();
		return r;
	}
	if (v == 2) {
		r = wind_el0t_register("pagehook", ph_el0_sync_core);
		if (!r) {
			ph_probe_state = 2;
			pr_err("[pagehook] probe2 装好 (SCS 安全跳板)\n");
		}
		return r;
	}
	if (v == 3) {
		r = wind_el0t_register("pagehook", ph_el0_sync_core);
		if (r)
			return r;
		wind_el0t_unregister("pagehook");
		pr_err("[pagehook] probe3 装/摘往返完成, el0t 已复原\n");
		return 0;
	}
	return -EINVAL;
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
		pp = ph_find((u64)va);
		if (!pp || !pp->inited)
			continue;
		if (atomic_read(&pp->state) == PH_STATE_SHADOW)
			ph_restore_pte(g_ph_mm, pp);
	}
	return 0;
}
static int ph_mm_release_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct mm_struct *mm = (struct mm_struct *)regs->regs[0];
	int i;
	(void)p;
	if (!mm || mm != g_ph_mm)
		return 0;
	for (i = 0; i < g_ph_page_cnt; ++i) {
		struct ph_page *pp = &g_ph_pages[i];
		if (!pp->inited)
			continue;
		if (atomic_read(&pp->state) == PH_STATE_SHADOW)
			ph_restore_pte(mm, pp);
	}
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
static int ph_el0_via_shared;
static int ph_install_hooks(void)
{
	int ret;
	ph_el0_sync_kp.pre_handler = ph_el0_sync_pre;
	ret = register_kprobe(&ph_el0_sync_kp);
	if (ret) {
		ret = wind_el0t_register("pagehook", ph_el0_sync_core);
		if (ret < 0) {
			return ret;
		}
		ph_el0_via_shared = 1;
	} else {
		ph_kp_el0_reg = 1;
	}
	ph_mprotect_kp.pre_handler = ph_mprotect_pre;
	ret = register_kprobe(&ph_mprotect_kp);
	if (ret == 0)
		ph_kp_mprot_reg = 1;
	else
		pr_warn("[pagehook] do_mprotect_pkey probe failed: %d\n", ret);
	ph_mm_release_kp.pre_handler = ph_mm_release_pre;
	ret = register_kprobe(&ph_mm_release_kp);
	if (ret == 0)
		ph_kp_mmrel_reg = 1;
	else
		pr_warn("[pagehook] mmput probe failed: %d\n", ret);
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
	if (ph_el0_via_shared) {
		wind_el0t_unregister("pagehook");
		ph_el0_via_shared = 0;
	}
	if (ph_probe_state == 2) {
		wind_el0t_unregister("pagehook");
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
    if (!ph_kp_el0_reg && !wind_el0t_installed() && g_ph_page_cnt == 0) {
    	ret = ph_install_hooks();
    	if (ret)
    		return ret;
    }
	mutex_lock(&g_ph_lock);
	for (i = 0; i < g_ph_page_cnt; ++i) {
		if (g_ph_pages[i].inited && g_ph_pages[i].va_page == page &&
		    g_ph_pages[i].mm == mm) {
			mutex_unlock(&g_ph_lock);
			pagehook_remove(mm, addr);
			mutex_lock(&g_ph_lock);
			break;
		}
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
		kh_put_page(opage);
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
		kh_put_page(spage);
		kh_put_page(opage);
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
int pagehook_remove(struct mm_struct *mm, u64 addr)
{
	struct ph_page *pp;
	u64 page = addr & PAGE_MASK;
	int i;
	if (!mm)
		return -EINVAL;
	mutex_lock(&g_ph_lock);
	pp = ph_find(page);
	if (!pp || pp->mm != mm) {
		mutex_unlock(&g_ph_lock);
		return -ENOENT;
	}
	{
		int rr = ph_restore_pte(mm, pp);
		if (rr) {
			pr_err("[pagehook] remove va=%llx restore 失败 %d\n",
			       (unsigned long long)pp->va_page, rr);
			mutex_unlock(&g_ph_lock);
			return rr;
		}
	}
	if (pp->shadow_page)
		kh_put_page(pp->shadow_page);
	if (pp->orig_page)
		kh_put_page(pp->orig_page);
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
	pp = ph_find(page);
	if (!pp || pp->mm != mm) {
		mutex_unlock(&g_ph_lock);
		return -ENOENT;
	}
	ret = ph_switch(mm, pp, PH_STATE_ORIG);
	if (ret == 0)
		atomic64_inc(&g_ph_view_orig);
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
void pagehook_module_exit(void)
{
	int i;
	for (i = 0; i < g_ph_page_cnt; ++i) {
		struct ph_page *pp = &g_ph_pages[i];
		if (!pp->inited)
			continue;
		ph_restore_pte(pp->mm, pp);
		if (pp->shadow_page)
			kh_put_page(pp->shadow_page);
		if (pp->orig_page)
			kh_put_page(pp->orig_page);
		memset(pp, 0, sizeof(*pp));
	}
	g_ph_page_cnt = 0;
	g_ph_mm = NULL;
	ph_remove_hooks();
}
int pagehook_module_init(void)
{
	memset(g_ph_pages, 0, sizeof(g_ph_pages));
	g_ph_page_cnt = 0;
	g_ph_mm = NULL;
	return 0;
}
