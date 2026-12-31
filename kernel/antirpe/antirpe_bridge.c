#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/init.h>
#include <linux/version.h>
#include "antirpe.h"
#include "antirpe_stealth.h"
#include "antirpe_bridge.h"

static bool wind_antirpe_enable = true;
module_param_named(antirpe_enable, wind_antirpe_enable, bool, 0);
MODULE_PARM_DESC(antirpe_enable, "Master switch for AntiRPE hiding/anti-probe subsystem");

module_param_named(drm_guard, g_ar_cfg.enable_drm_guard, bool, 0);
module_param_named(mem_guard, g_ar_cfg.enable_mem_guard, bool, 0);
module_param_named(lpe_guard, g_ar_cfg.enable_lpe_guard, bool, 0);
module_param_named(mount_guard, g_ar_cfg.enable_mount_guard, bool, 0);
module_param_named(supercall_guard, g_ar_cfg.enable_supercall_guard, bool, 0);
module_param_named(sc_guard, g_ar_cfg.enable_sc_guard, bool, 0);
module_param_named(stealth, g_ar_cfg.stealth, int, 0);
module_param_named(pmicwd_honeypot, g_ar_cfg.pmicwd_honeypot, bool, 0);
module_param_named(spoof_bootstate, g_ar_cfg.spoof_bootstate, bool, 0);
module_param_named(mountdata_mode, g_ar_cfg.mountdata_mode, int, 0);
module_param_named(protect_root_probes, g_ar_cfg.protect_from_root_probes, bool, 0);
module_param_named(min_app_uid, g_ar_cfg.min_app_uid, uint, 0);
module_param_string(target_comms, g_ar_cfg.target_comms_raw,
		    sizeof(g_ar_cfg.target_comms_raw), 0);
module_param_string(allow_comms, g_ar_cfg.allow_comms_raw,
		    sizeof(g_ar_cfg.allow_comms_raw), 0);
module_param_string(protected_mods, g_ar_cfg.protected_mods_raw,
		    sizeof(g_ar_cfg.protected_mods_raw), 0);
module_param_string(protected_keywords, g_ar_cfg.protected_keywords_raw,
		    sizeof(g_ar_cfg.protected_keywords_raw), 0);
module_param_string(protected_phys, g_ar_cfg.protected_phys_raw,
		    sizeof(g_ar_cfg.protected_phys_raw), 0);

static int g_ar_started;

unsigned long antirpe_self_module_size(void)
{
	struct module *m = THIS_MODULE;
	unsigned long total = 0;

	if (!m)
		return 0;
#if ANTIRPE_HAVE_MOD_MEM
	{
		int t;
		for (t = 0; t < MOD_MEM_NUM_TYPES; t++)
			total += m->mem[t].size;
	}
#else
	total = m->core_layout.size + m->init_layout.size;
#endif
	return total;
}

int wind_ar_active(void)
{
	return READ_ONCE(g_ar_started);
}

int wind_ar_stealth_mode(void)
{
	if (!READ_ONCE(g_ar_started))
		return 0;
	return g_ar_cfg.stealth;
}

int wind_ar_start(void)
{
	int ret;

	if (!wind_antirpe_enable)
		return 0;
	if (READ_ONCE(g_ar_started))
		return 0;

	ret = antirpe_policy_init();
	if (ret)
		return ret;
	ret = antirpe_symbols_init();
	if (ret)
		goto err_policy;
	ret = antirpe_syscall_init();
	if (ret)
		goto err_policy;
	ret = antirpe_fops_init();
	if (ret)
		goto err_syscall;

	(void)antirpe_sc_init();
	(void)antirpe_drm_init();
	(void)antirpe_memguard_init();
	(void)antirpe_lpe_init();
	(void)antirpe_mount_init();
	(void)antirpe_supercall_init();
	(void)antirpe_stealth_init();
	WRITE_ONCE(g_ar_started, 1);
	return 0;

err_syscall:
	antirpe_syscall_exit();
err_policy:
	antirpe_policy_exit();
	return ret;
}

void wind_ar_stop(void)
{
	if (!READ_ONCE(g_ar_started))
		return;
	WRITE_ONCE(g_ar_started, 0);
	antirpe_stealth_exit();
	antirpe_supercall_exit();
	antirpe_mount_exit();
	antirpe_lpe_exit();
	antirpe_memguard_exit();
	antirpe_drm_exit();
	antirpe_sc_exit();
	antirpe_fops_exit();
	antirpe_syscall_exit();
	antirpe_policy_exit();
}

#ifdef MODULE_IMPORT_NS
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
#endif
