/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_COMPAT_H
#define _ANTIRPE_COMPAT_H

#include <linux/version.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/fs.h>

/*
 * Kernel 5.10 ~ 6.18 compatibility definitions for Android GKI (ARM64).
 */

/* Clang kCFI replaced legacy jump-table CFI (.cfi_jt) in Linux 6.1. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define ANTIRPE_USE_KCFI 1
#else
#define ANTIRPE_USE_KCFI 0
#endif

/* kallsyms_on_each_match_symbol appeared in Linux 6.1. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define ANTIRPE_HAVE_MATCH_SYMBOL 1
#else
#define ANTIRPE_HAVE_MATCH_SYMBOL 0
#endif

/* kallsyms_on_each_symbol callback dropped `struct module *` in Linux 6.6. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
#define ANTIRPE_KALLSYMS_CB_NO_MOD 1
#else
#define ANTIRPE_KALLSYMS_CB_NO_MOD 0
#endif

/* struct module replaced core_layout/init_layout with mem[] in Linux 6.4. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
#define ANTIRPE_HAVE_MOD_MEM 1
#else
#define ANTIRPE_HAVE_MOD_MEM 0
#endif

/* VMA flag mutator helper: Android backported vm_flags_set() to android14-6.1. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static inline void antirpe_vm_flags_set(struct vm_area_struct *vma, vm_flags_t flags)
{
	vm_flags_set(vma, flags);
}

static inline void antirpe_vm_flags_clear(struct vm_area_struct *vma, vm_flags_t flags)
{
	vm_flags_clear(vma, flags);
}
#else
static inline void antirpe_vm_flags_set(struct vm_area_struct *vma, unsigned long flags)
{
	vma->vm_flags |= flags;
}

static inline void antirpe_vm_flags_clear(struct vm_area_struct *vma, unsigned long flags)
{
	vma->vm_flags &= ~flags;
}
#endif

/* Safe task comm snapshot avoiding READ_ONCE() array issues across 5.10 ~ 6.18. */
static inline void antirpe_get_comm(char buf[TASK_COMM_LEN], struct task_struct *tsk)
{
	if (!tsk) {
		buf[0] = '\0';
		return;
	}
	rcu_read_lock();
	strscpy(buf, tsk->comm, TASK_COMM_LEN);
	rcu_read_unlock();
}

/* Silence production console output unless ANTIRPE_DEBUG is explicitly enabled. */
#ifdef ANTIRPE_DEBUG
#define ar_dbg(fmt, ...) pr_info("[ar] " fmt, ##__VA_ARGS__)
#define ar_err(fmt, ...) pr_err("[ar] " fmt, ##__VA_ARGS__)
#else
#define ar_dbg(fmt, ...) do { } while (0)
#define ar_err(fmt, ...) do { } while (0)
#endif

#ifndef MODULE_IMPORT_NS_STR
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#define ANTIRPE_IMPORT_NS(ns) MODULE_IMPORT_NS(#ns)
#else
#define ANTIRPE_IMPORT_NS(ns) MODULE_IMPORT_NS(ns)
#endif
#endif

/*
 * Check whether kernel pointer falls inside this module's loaded text/data/rodata
 * regions (used by /proc/kcore and /dev/mem scrubbers).
 */
static inline bool antirpe_addr_in_self(unsigned long addr)
{
	struct module *m = THIS_MODULE;

	if (!m)
		return false;

#if ANTIRPE_HAVE_MOD_MEM
	{
		int t;
		for (t = 0; t < MOD_MEM_NUM_TYPES; t++) {
			unsigned long base = (unsigned long)m->mem[t].base;
			unsigned long size = m->mem[t].size;
			if (base && size && addr >= base && addr < base + size)
				return true;
		}
	}
#else
	{
		unsigned long cbase = (unsigned long)m->core_layout.base;
		unsigned long csize = m->core_layout.size;
		unsigned long ibase = (unsigned long)m->init_layout.base;
		unsigned long isize = m->init_layout.size;
		if (cbase && csize && addr >= cbase && addr < cbase + csize)
			return true;
		if (ibase && isize && addr >= ibase && addr < ibase + isize)
			return true;
	}
#endif
	return false;
}

/* Range overlap helper for [start, start + len) against this module. */
static inline bool antirpe_range_overlaps_self(unsigned long start, size_t len,
					       unsigned long *hit_start,
					       unsigned long *hit_end)
{
	unsigned long end;
	struct module *m = THIS_MODULE;
	bool found = false;

	if (!m || !len)
		return false;
	end = start + len;
	if (end < start)
		end = ULONG_MAX;

#if ANTIRPE_HAVE_MOD_MEM
	{
		int t;
		unsigned long lo = ULONG_MAX, hi = 0;
		for (t = 0; t < MOD_MEM_NUM_TYPES; t++) {
			unsigned long base = (unsigned long)m->mem[t].base;
			unsigned long size = m->mem[t].size;
			unsigned long mend = base + size;
			if (!base || !size)
				continue;
			if (start < mend && end > base) {
				unsigned long ov_lo = max(start, base);
				unsigned long ov_hi = min(end, mend);
				if (ov_lo < lo)
					lo = ov_lo;
				if (ov_hi > hi)
					hi = ov_hi;
				found = true;
			}
		}
		if (found && hit_start && hit_end) {
			*hit_start = lo;
			*hit_end = hi;
		}
	}
#else
	{
		unsigned long cbase = (unsigned long)m->core_layout.base;
		unsigned long csize = m->core_layout.size;
		unsigned long cend = cbase + csize;
		if (cbase && csize && start < cend && end > cbase) {
			if (hit_start)
				*hit_start = max(start, cbase);
			if (hit_end)
				*hit_end = min(end, cend);
			found = true;
		}
	}
#endif
	return found;
}

/* Obtain kernel __stext / __etext boundaries when resolved dynamically. */
extern unsigned long antirpe_self_module_size(void);

#endif /* _ANTIRPE_COMPAT_H */
