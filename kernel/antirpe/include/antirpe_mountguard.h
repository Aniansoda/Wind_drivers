/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_MOUNTGUARD_H
#define _ANTIRPE_MOUNTGUARD_H

#include <linux/types.h>

/*
 * Neutralizes `mountdata` attacks that remount /dev/block/... (or dm-*, loop*)
 * partitions into app-private directories to bypass VFS/KernelSU/SUSFS hiding.
 *
 * Modes (configured via module_param `mountdata_mode`):
 *   0: audit only (no enforcement)
 *   1: return -EBUSY (matches Linux exclusive block-device conflict)
 *   2: (default) transparently bind-mount the existing sanitized mountpoint
 *      read-only so fstype/s_magic/st_dev remain authentic without bypassing VFS.
 */

/* Record a spoofed mountpoint target so /proc/self/mountinfo stays consistent. */
bool antirpe_mount_is_redirected(const char *target_path, char *orig_dev_out, size_t dev_len);

#endif /* _ANTIRPE_MOUNTGUARD_H */
