/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_LPE_GUARD_H
#define _ANTIRPE_LPE_GUARD_H

#include <linux/fs.h>
#include <linux/types.h>

/*
 * Vector 2 defenses:
 * - /proc/pmicwd (ktool) command neutralization & optional honeypot mode
 * - /dev/mem, /dev/kmem, /proc/kcore scrubbing (constant-work masked reads)
 * - /proc/modules (klsmod), /proc/kallsyms, /sys/kernel/debug/kprobes/list
 * - /dev/kmsg (kdmesg) line redaction
 * - /proc/cmdline & /proc/bootconfig optional bootstate spoofing
 * - /proc/self/mountinfo consistency filtering
 * - init_module / finit_module gating for untrusted callers
 */

int antirpe_lpe_wrap_pmicwd(struct file *file);
int antirpe_lpe_wrap_devmem(struct file *file, bool is_kmem);
int antirpe_lpe_wrap_kcore(struct file *file);
int antirpe_lpe_wrap_kmsg(struct file *file);
int antirpe_lpe_wrap_modules(struct file *file);
int antirpe_lpe_wrap_kallsyms(struct file *file);
int antirpe_lpe_wrap_kprobes(struct file *file);
int antirpe_lpe_wrap_cmdline(struct file *file);
int antirpe_lpe_wrap_bootconfig(struct file *file);
int antirpe_lpe_wrap_mountinfo(struct file *file);

#endif /* _ANTIRPE_LPE_GUARD_H */
