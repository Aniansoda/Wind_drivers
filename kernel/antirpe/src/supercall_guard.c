// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <linux/string.h>

#include "antirpe.h"
#include "antirpe_supercall.h"
#include "antirpe_syscall.h"

static antirpe_syscall_fn_t orig_truncate;
static antirpe_syscall_fn_t orig_prctl;

/*
 * Heuristic detection of APatch/KernelPatch SuperCall invocations multiplexed
 * over __NR_truncate (ARM64 syscall 45).
 *
 * Normal truncate(path, length) expects a user path string and non-negative
 * byte length (typically with args[2..5] unused/zero). APatch passes
 * (key_ptr, ver_and_cmd, arg1, arg2, ...), where ver_and_cmd packs cmd IDs
 * in 0x1000..0x1100 or version bytes in the upper 16 bits.
 */
static bool looks_like_supercall_probe(const struct pt_regs *regs)
{
	unsigned long arg1 = regs->regs[1];
	u32 cmd_low = (u32)(arg1 & 0xFFFF);
	u32 ver_hi = (u32)((arg1 >> 16) & 0xFFFF);

	if (cmd_low >= ANTIRPE_APATCH_HELLO_CMD && cmd_low <= ANTIRPE_APATCH_MAX_CMD)
		return true;
	if (ver_hi != 0 && cmd_low != 0 && regs->regs[2] != 0)
		return true;
	return false;
}

static asmlinkage long antirpe_sys_truncate(const struct pt_regs *regs)
{
	if (unlikely(!orig_truncate))
		return -ENOSYS;

	if (g_ar_cfg.enable_supercall_guard &&
	    !antirpe_is_trusted_supercall_caller(current) &&
	    looks_like_supercall_probe(regs)) {
		struct pt_regs stock_regs = *regs;

		/*
		 * Route down the REAL stock sys_truncate() VFS path with a
		 * non-SuperCall length (0) and cleared upper registers so:
		 *  - APatch's SuperCall branch never matches (no hello magic / key oracle)
		 *  - Error code (-ENOENT / -EFAULT / -EINVAL) AND VFS latency
		 *    remain indistinguishable from an unmodified Linux kernel.
		 */
		stock_regs.regs[1] = 0;
		stock_regs.regs[2] = 0;
		stock_regs.regs[3] = 0;
		stock_regs.regs[4] = 0;
		stock_regs.regs[5] = 0;
		atomic64_inc(&g_ar_stats.supercall_cloaked);
		ar_dbg("cloaked supercall probe on __NR_truncate from tgid=%d\n",
		       current->tgid);
		return orig_truncate(&stock_regs);
	}

	return orig_truncate(regs);
}

static asmlinkage long antirpe_sys_prctl(const struct pt_regs *regs)
{
	unsigned long option = regs->regs[0];

	if (unlikely(!orig_prctl))
		return -ENOSYS;

	if (g_ar_cfg.enable_supercall_guard &&
	    option == ANTIRPE_KSU_PRCTL_OPTION &&
	    !antirpe_is_trusted_supercall_caller(current)) {
		struct pt_regs stock_regs = *regs;

		/*
		 * Substitute with an unused option value so stock ksys_prctl()
		 * runs its exact LSM hook + default -EINVAL switch branch with
		 * identical timing and no magic-option leakage.
		 */
		stock_regs.regs[0] = 0x7FFFFFFFUL;
		atomic64_inc(&g_ar_stats.supercall_cloaked);
		ar_dbg("cloaked prctl magic probe from tgid=%d\n", current->tgid);
		return orig_prctl(&stock_regs);
	}

	return orig_prctl(regs);
}

int antirpe_supercall_init(void)
{
	if (!g_ar_cfg.enable_supercall_guard)
		return 0;

	antirpe_syscall_hook(__NR_truncate, antirpe_sys_truncate, &orig_truncate);
	antirpe_syscall_hook(__NR_prctl, antirpe_sys_prctl, &orig_prctl);
	return 0;
}

void antirpe_supercall_exit(void)
{
	if (!g_ar_cfg.enable_supercall_guard)
		return;

	antirpe_syscall_unhook(__NR_truncate);
	antirpe_syscall_unhook(__NR_prctl);
}
