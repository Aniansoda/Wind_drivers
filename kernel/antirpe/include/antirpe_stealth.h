/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_STEALTH_H
#define _ANTIRPE_STEALTH_H

#include <linux/types.h>

/*
 * KernelSU-style LKM stealth modes (configured via module_param `stealth`):
 *   0: Visible in /sys/module and /proc/modules (untrusted callers still
 *      filtered by sc_guard). Safe for interactive debugging and rmmod.
 *   1: (Default in non-debug builds, KernelSU parity) Removes sysfs entry via
 *      kobject_del(&THIS_MODULE->mkobj.kobj) and wipes module args bytes in
 *      place so insmod parameters cannot be recovered from heap memory.
 *   2: Deep stealth — level 1 plus stop_machine()-synchronized unlink of
 *      THIS_MODULE->list so the module disappears from /proc/modules,
 *      /proc/kallsyms, lsmod, and find_module() globally (disables rmmod).
 */
enum antirpe_stealth_mode {
	ANTIRPE_STEALTH_OFF    = 0,
	ANTIRPE_STEALTH_KSU    = 1,
	ANTIRPE_STEALTH_UNLINK = 2,
};

int antirpe_stealth_init(void);
void antirpe_stealth_exit(void);
int antirpe_stealth_hide_now(int mode);
bool antirpe_stealth_is_unlinked(void);

#endif /* _ANTIRPE_STEALTH_H */
