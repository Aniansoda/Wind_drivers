// SPDX-License-Identifier: GPL-2.0-only
#ifdef __aarch64__

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include "antirpe.h"
#include "antirpe_patch.h"
#include "antirpe_symbols.h"

extern int wind_patch_kernel_text(unsigned long va, const void *buf, size_t len);

unsigned long antirpe_virt_to_phys(unsigned long addr, int *err)
{
	struct mm_struct *mm = (struct mm_struct *)g_ar_syms.init_mm;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *pte;

	if (err)
		*err = 0;
	if (!mm)
		goto fail;

	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		goto fail;

	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		goto fail;
#if defined(p4d_leaf)
	if (p4d_leaf(*p4d))
		return __p4d_to_phys(*p4d) + (addr & ~P4D_MASK);
#endif

	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		goto fail;
#if defined(pud_leaf)
	if (pud_leaf(*pud))
		return __pud_to_phys(*pud) + (addr & ~PUD_MASK);
#endif

	pmd = pmd_offset(pud, addr);
#if defined(pmd_leaf)
	if (pmd_leaf(*pmd))
		return __pmd_to_phys(*pmd) + (addr & ~PMD_MASK);
#endif
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		goto fail;

	pte = pte_offset_kernel(pmd, addr);
	if (!pte || !pte_present(*pte))
		goto fail;

	return __pte_to_phys(*pte) + (addr & ~PAGE_MASK);

fail:
	if (err)
		*err = -ENOENT;
	return 0;
}

int antirpe_patch_rodata(void *dst, const void *src, size_t len, int flags)
{
	(void)flags;
	if (!dst || !src || !len)
		return -EINVAL;
	return wind_patch_kernel_text((unsigned long)dst, src, len);
}

#endif /* __aarch64__ */
