/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_SUPERCALL_H
#define _ANTIRPE_SUPERCALL_H

#include <linux/types.h>

/*
 * Cloaks APatch/KernelPatch SuperCall (__NR_truncate / ARM64 syscall 45)
 * and KernelSU/variant prctl magic probes from untrusted callers.
 *
 * Anti-side-channel design: instead of short-circuiting with a fast error
 * return, untrusted probes are routed down the stock kernel slow path
 * (real VFS lookup in sys_truncate or default -EINVAL branch in sys_prctl)
 * so both error codes and latency match a completely unmodified kernel.
 */

/* Known probe magic constants (non-exhaustive, heuristic-backed). */
#define ANTIRPE_APATCH_HELLO_CMD    0x1000
#define ANTIRPE_APATCH_KLOG_CMD     0x1004
#define ANTIRPE_APATCH_MAX_CMD      0x1100
#define ANTIRPE_KSU_PRCTL_OPTION    0xDEADBEEF

#endif /* _ANTIRPE_SUPERCALL_H */
