/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_MEMGUARD_H
#define _ANTIRPE_MEMGUARD_H

#include <linux/fs.h>
#include <linux/types.h>

/*
 * Copy-on-write shadow memory sink for protected graphics daemons
 * (surfaceflinger, composer-service, etc.).
 *
 * Writes from untrusted callers to protected targets are absorbed into a
 * bounded per-(caller_tgid, target_tgid) shadow overlay table instead of
 * touching the target's real memory. Subsequent reads from the SAME caller
 * overlay the shadow bytes on top of real memory, keeping read-after-write
 * verification self-consistent while the target process executes untouched.
 */

/* Wrap a /proc/<pid>/mem file descriptor when target is protected. */
int antirpe_memguard_wrap_proc_mem(struct file *file, pid_t target_tgid);

/* Shadow write/read helpers shared by /proc/<pid>/mem, process_vm_*, and ptrace. */
ssize_t antirpe_memguard_shadow_write(pid_t caller_tgid, pid_t target_tgid,
				      unsigned long addr, const void *kbuf, size_t len);
void antirpe_memguard_overlay_read(pid_t caller_tgid, pid_t target_tgid,
				   unsigned long addr, void *kbuf, size_t len);

/* Read/write arbitrary byte slices of a target process mm safely (no patch). */
bool antirpe_memguard_has_entries(pid_t caller_tgid, pid_t target_tgid);

#endif /* _ANTIRPE_MEMGUARD_H */
