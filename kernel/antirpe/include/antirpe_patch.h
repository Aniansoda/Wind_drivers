/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_PATCH_H
#define _ANTIRPE_PATCH_H

#include <linux/types.h>

#define ANTIRPE_PATCH_FLUSH_DCACHE (1 << 0)
#define ANTIRPE_PATCH_FLUSH_ICACHE (1 << 1)

/* Translate a kernel virtual address to physical using init_mm page tables. */
unsigned long antirpe_virt_to_phys(unsigned long addr, int *err);

/* Atomically patch read-only kernel data (e.g. sys_call_table slot) via fixmap. */
int antirpe_patch_rodata(void *dst, const void *src, size_t len, int flags);

#endif /* _ANTIRPE_PATCH_H */
