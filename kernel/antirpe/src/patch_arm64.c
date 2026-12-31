// SPDX-License-Identifier: GPL-2.0-only
#ifdef __aarch64__

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/stop_machine.h>
#include <linux/uaccess.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <asm/cacheflush.h>
#include <asm/fixmap.h>
#include <asm/pgtable.h>

#include "antirpe.h"
#include "antirpe_patch.h"
#include "antirpe_symbols.h"

/*
 * dcache_clean_inval_poc replaced __flush_dcache_area in Linux 5.14 and was
 * backported to android13-5.10 (not android12-5.10). Kbuild detects which
 * helper exists in asm/cacheflush.h via ANTIRPE_NEW_DCACHE_FLUSH.
 */
#if ANTIRPE_NEW_DCACHE_FLUSH
#define ar_flush_dcache(start, sz) do { \
	unsigned long __s = (unsigned long)(start); \
	dcache_clean_inval_poc(__s, __s + (sz)); \
} while (0)
#define ar_flush_icache(start, end) caches_clean_inval_pou((start), (end))
#else
#define ar_flush_dcache(start, sz) __flush_dcache_area((void *)(start), (sz))
#define ar_flush_icache(start, end) __flush_icache_range((start), (end))
#endif

/*
 * Walk init_mm page tables directly so huge-page mappings (2MB/1GB sections)
 * in kernel .rodata resolve accurately across all kernels 5.10 ~ 6.18.
 */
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

struct rodata_patch_info {
	void *dst;
	const void *src;
	size_t len;
	atomic_t cpu_count;
	int flags;
};

static int patch_rodata_nosync(void *dst, const void *src, size_t len, int flags)
{
	unsigned long va = (unsigned long)dst;
	unsigned long phy;
	void *map;
	int err = 0;
	int ret;

	/* Reject writes spanning a page boundary to keep single fixmap slot safe. */
	if (!len || ((va & ~PAGE_MASK) + len > PAGE_SIZE))
		return -EINVAL;

	phy = antirpe_virt_to_phys(va, &err);
	if (err)
		return err;

	map = (void *)set_fixmap_offset(FIX_TEXT_POKE0, phy);
	ret = (int)copy_to_kernel_nofault(map, src, len);
	clear_fixmap(FIX_TEXT_POKE0);

	if (!ret) {
		if (flags & ANTIRPE_PATCH_FLUSH_ICACHE)
			ar_flush_icache((uintptr_t)dst, (uintptr_t)dst + len);
		if (flags & ANTIRPE_PATCH_FLUSH_DCACHE)
			ar_flush_dcache(dst, len);
	}
	return ret;
}

static int patch_rodata_stop_cb(void *arg)
{
	struct rodata_patch_info *info = arg;
	int total = num_online_cpus();
	int ret = 0;

	if (atomic_inc_return(&info->cpu_count) == total) {
		ret = patch_rodata_nosync(info->dst, info->src, info->len, info->flags);
		atomic_inc(&info->cpu_count);
	} else {
		while (atomic_read(&info->cpu_count) <= total)
			cpu_relax();
		isb();
	}
	return ret;
}

int antirpe_patch_rodata(void *dst, const void *src, size_t len, int flags)
{
	struct rodata_patch_info info = {
		.dst = dst,
		.src = src,
		.len = len,
		.cpu_count = ATOMIC_INIT(0),
		.flags = flags,
	};

	if (!dst || !src || !len)
		return -EINVAL;

	return stop_machine(patch_rodata_stop_cb, &info, cpu_online_mask);
}

#endif /* __aarch64__ */
