// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kobject.h>
#include <linux/list.h>
#include <linux/stop_machine.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/string.h>
#include <asm/barrier.h>

#include "antirpe.h"
#include "antirpe_stealth.h"
#include "antirpe_symbols.h"

static bool sysfs_hidden;
static bool list_unlinked;

/*
 * KernelSU-style native module_blacklist integration (comma-separated module
 * names using underscores, e.g. block_modules=foo_drv,bar_helper).
 * Merges into the kernel's global `module_blacklist` pointer without adding
 * extra runtime hooks.
 */
static char block_modules_raw[256];

static int block_modules_param_set(const char *val, const struct kernel_param *kp)
{
	if (!val || !val[0])
		return 0;

	if (strscpy(block_modules_raw, val, sizeof(block_modules_raw)) < 0)
		ar_err("block_modules truncated\n");
	return 0;
}

static const struct kernel_param_ops block_modules_param_ops = {
	.flags = KERNEL_PARAM_OPS_FL_NOARG,
	.set = block_modules_param_set,
};
module_param_cb(block_modules, &block_modules_param_ops, NULL, 0);

static void apply_module_blacklist(void)
{
	char **native_blacklist;
	const char *existing;
	char *merged;
	size_t existing_len;

	if (!block_modules_raw[0])
		return;

	native_blacklist = (char **)antirpe_lookup_kernel_symbol("module_blacklist");
	if (!native_blacklist) {
		ar_err("module_blacklist symbol not found\n");
		return;
	}

	existing = READ_ONCE(*native_blacklist);
	existing_len = existing ? strlen(existing) : 0;

	merged = kasprintf(GFP_KERNEL, "%s%s%s",
			   existing_len ? existing : "",
			   existing_len ? "," : "",
			   block_modules_raw);
	if (!merged) {
		ar_err("failed to allocate merged module_blacklist\n");
		return;
	}

	/*
	 * Release-publish so lockless blacklisted() readers never observe the
	 * new pointer before string contents are visible. Intentionally never
	 * restored on exit to avoid racing lockless readers against NULL/freed mem.
	 */
	smp_store_release(native_blacklist, merged);
	kick_all_cpus_sync();
	ar_dbg("module_blacklist updated\n");
}

/* Overwrite module cmdline args in place (do NOT free; free_module() kfrees it). */
static void wipe_module_args(void)
{
	struct module *m = THIS_MODULE;
	size_t len;

	if (!m || !m->args)
		return;
	len = strlen(m->args);
	if (len)
		memzero_explicit(m->args, len);
}

/* Wipe raw param buffers stored inside our module data section after parsing. */
static void wipe_cfg_raw_buffers(void)
{
	memzero_explicit(g_ar_cfg.target_comms_raw, sizeof(g_ar_cfg.target_comms_raw));
	memzero_explicit(g_ar_cfg.allow_comms_raw, sizeof(g_ar_cfg.allow_comms_raw));
	memzero_explicit(g_ar_cfg.protected_mods_raw, sizeof(g_ar_cfg.protected_mods_raw));
	memzero_explicit(g_ar_cfg.protected_keywords_raw, sizeof(g_ar_cfg.protected_keywords_raw));
	memzero_explicit(g_ar_cfg.protected_phys_raw, sizeof(g_ar_cfg.protected_phys_raw));
	memzero_explicit(block_modules_raw, sizeof(block_modules_raw));
}

/*
 * Remove THIS_MODULE->list under stop_machine() so no concurrent CPU is
 * walking the kernel `modules` list (e.g. /proc/modules or kallsyms scan).
 */
static int unlink_module_list_cb(void *arg)
{
	struct module *m = (struct module *)arg;

	if (!list_empty(&m->list))
		list_del_init(&m->list);
	return 0;
}

bool antirpe_stealth_is_unlinked(void)
{
	return READ_ONCE(list_unlinked);
}

int antirpe_stealth_hide_now(int mode)
{
	struct module *m = THIS_MODULE;

	if (!m || mode <= ANTIRPE_STEALTH_OFF)
		return 0;

	/*
	 * Level 1 (KernelSU parity): remove /sys/module/<name> (including
	 * holders/, sections/, notes/, parameters/) and scrub cmdline args.
	 */
	if (!sysfs_hidden) {
		kobject_del(&m->mkobj.kobj);
		sysfs_hidden = true;
	}

	wipe_module_args();
	wipe_cfg_raw_buffers();

	/*
	 * Level 2 (deep stealth): unlink from the global `modules` list so
	 * lsmod, /proc/modules, /proc/kallsyms module lookup, and find_module()
	 * no longer see this module even via direct kernel memory reads.
	 */
	if (mode >= ANTIRPE_STEALTH_UNLINK && !list_unlinked) {
		stop_machine(unlink_module_list_cb, m, cpu_online_mask);
		WRITE_ONCE(list_unlinked, true);
	}

	ar_dbg("stealth applied (mode=%d sysfs_hidden=%d unlinked=%d)\n",
	       mode, sysfs_hidden, list_unlinked);
	return 0;
}

int antirpe_stealth_init(void)
{
	apply_module_blacklist();
	return antirpe_stealth_hide_now(g_ar_cfg.stealth);
}

void antirpe_stealth_exit(void)
{
	/* Nothing to restore safely: module_blacklist stays valid by design. */
}
