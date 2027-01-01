/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_SYSCALL_H
#define _ANTIRPE_SYSCALL_H

#include <linux/types.h>
#include <linux/ptrace.h>
#include <asm/unistd.h>

typedef long (*antirpe_syscall_fn_t)(const struct pt_regs *regs);

struct antirpe_syscall_slot {
	int nr;
	unsigned long slot_addr;
	unsigned long orig_addr;
	unsigned long hook_addr;
	bool active;
};

int antirpe_syscall_hook(int nr, antirpe_syscall_fn_t fn, antirpe_syscall_fn_t *orig_out);
void antirpe_syscall_unhook(int nr);

/*
 * Used by anti-side-channel scrubbers (/proc/kcore, /dev/mem) to replace
 * patched sys_call_table pointer bytes with pristine original pointers inside
 * caller read buffers.
 */
void antirpe_syscall_scrub_kread(unsigned long vaddr, void *buf, size_t len);
void antirpe_syscall_scrub_physread(phys_addr_t paddr, void *buf, size_t len);

/* Read-only helper to fetch original handler for syscall nr. */
antirpe_syscall_fn_t antirpe_syscall_get_orig(int nr);

#endif /* _ANTIRPE_SYSCALL_H */
