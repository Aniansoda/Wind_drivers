/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_SYMBOLS_H
#define _ANTIRPE_SYMBOLS_H

#include <linux/types.h>
#include <linux/mm_types.h>

unsigned long antirpe_lookup_symbol(const char *name);
unsigned long antirpe_lookup_kernel_symbol(const char *name);
int antirpe_lookup_symbols_batch(const char *const *names, unsigned long *addrs, u32 count);
void *antirpe_resolve_func_symbol(const char *name);

/* Dynamically resolved core kernel addresses (no reliance on unexported symbols). */
struct antirpe_core_syms {
	unsigned long sys_call_table;
	unsigned long init_mm;
	unsigned long stext;
	unsigned long etext;
	unsigned long rodata_start;
	unsigned long rodata_end;
	unsigned long kallsyms_on_each_symbol;
	unsigned long kallsyms_on_each_match_symbol;
	unsigned long kprobe_blacklist;
	unsigned long do_sys_openat2;
	unsigned long do_mount;
	unsigned long kern_path;
};

extern struct antirpe_core_syms g_ar_syms;

#endif /* _ANTIRPE_SYMBOLS_H */
