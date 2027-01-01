// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/mount.h>
#include <uapi/linux/mount.h>
#include <linux/namei.h>
#include <linux/fs.h>
#include <linux/spinlock.h>
#include <linux/errno.h>

#include "antirpe.h"
#include "antirpe_mountguard.h"
#include "antirpe_syscall.h"
#include "antirpe_symbols.h"
#include "sym.h"

/* Resolved via kallsyms (no dependency on EXPORT_SYMBOL of path_mount). */
typedef int (*ar_path_mount_t)(const char *dev_name, struct path *path,
			       const char *type_page, unsigned long flags,
			       void *data_page);
static ar_path_mount_t path_mount_fn;

#define AR_MAX_REDIR_MOUNTS 32

struct redir_mount_entry {
	bool used;
	char target[256];
	char orig_dev[128];
};

static DEFINE_SPINLOCK(redir_lock);
static struct redir_mount_entry redir_entries[AR_MAX_REDIR_MOUNTS];

static antirpe_syscall_fn_t orig_mount;
static antirpe_syscall_fn_t orig_move_mount;

static void record_redirected_mount(const char *target, const char *orig_dev)
{
	unsigned long flags;
	int i, free_idx = -1;

	spin_lock_irqsave(&redir_lock, flags);
	for (i = 0; i < AR_MAX_REDIR_MOUNTS; i++) {
		if (redir_entries[i].used &&
		    strcmp(redir_entries[i].target, target) == 0) {
			strscpy(redir_entries[i].orig_dev, orig_dev,
				sizeof(redir_entries[i].orig_dev));
			spin_unlock_irqrestore(&redir_lock, flags);
			return;
		}
		if (!redir_entries[i].used && free_idx < 0)
			free_idx = i;
	}
	if (free_idx >= 0) {
		redir_entries[free_idx].used = true;
		strscpy(redir_entries[free_idx].target, target,
			sizeof(redir_entries[free_idx].target));
		strscpy(redir_entries[free_idx].orig_dev, orig_dev,
			sizeof(redir_entries[free_idx].orig_dev));
	}
	spin_unlock_irqrestore(&redir_lock, flags);
}

bool antirpe_mount_is_redirected(const char *target_path, char *orig_dev_out, size_t dev_len)
{
	unsigned long flags;
	int i;
	bool found = false;

	spin_lock_irqsave(&redir_lock, flags);
	for (i = 0; i < AR_MAX_REDIR_MOUNTS; i++) {
		if (redir_entries[i].used &&
		    strcmp(redir_entries[i].target, target_path) == 0) {
			if (orig_dev_out && dev_len)
				strscpy(orig_dev_out, redir_entries[i].orig_dev, dev_len);
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&redir_lock, flags);
	return found;
}

static bool is_raw_block_source(const char *dev)
{
	if (!dev || !dev[0])
		return false;
	if (strncmp(dev, "/dev/block/", 11) == 0)
		return true;
	if (strncmp(dev, "/dev/dm-", 8) == 0)
		return true;
	if (strncmp(dev, "/dev/loop", 9) == 0)
		return true;
	if (strncmp(dev, "/dev/sd", 7) == 0 || strncmp(dev, "/dev/mmcblk", 11) == 0)
		return true;
	return false;
}

static bool is_private_remount_target(const char *dir)
{
	if (!dir || !dir[0])
		return false;
	if (strncmp(dir, "/data/data/", 11) == 0 ||
	    strncmp(dir, "/data/user/", 11) == 0 ||
	    strncmp(dir, "/data/user_de/", 14) == 0 ||
	    strncmp(dir, "/data/local/tmp/", 16) == 0 ||
	    strncmp(dir, "/sdcard/", 8) == 0 ||
	    strncmp(dir, "/storage/emulated/", 18) == 0)
		return true;
	return false;
}

/*
 * Map a targeted block device name to an existing sanitized Android mountpoint
 * so a read-only bind-mount preserves authentic fstype/s_magic/st_dev while
 * continuing to enforce KernelSU/SUSFS/VFS hiding.
 */
static const char *pick_sanitized_source(const char *dev)
{
	if (strstr(dev, "userdata") || strstr(dev, "data"))
		return "/data";
	if (strstr(dev, "system_ext"))
		return "/system_ext";
	if (strstr(dev, "product"))
		return "/product";
	if (strstr(dev, "vendor"))
		return "/vendor";
	if (strstr(dev, "system") || strstr(dev, "super"))
		return "/";
	return "/data";
}

/*
 * Perform a sanitized read-only bind-mount by forwarding a stack-constructed
 * pt_regs frame directly to original sys_mount with a kernel-staged string?
 * Note: sys_mount expects __user pointers, so we use path_mount() directly
 * (exported with VFS namespace on GKI 5.10 ~ 6.18).
 */
static int __nocfi do_sanitized_bind(const char *src_path, const char *dst_path)
{
	struct path dst_p;
	int ret;

	if (!path_mount_fn)
		return -ENOENT;

	ret = wind_kern_path(dst_path, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &dst_p);
	if (ret)
		return ret;

	ret = path_mount_fn(src_path, &dst_p, NULL, MS_BIND | MS_RDONLY, NULL);
	wind_path_put(&dst_p);
	return ret;
}

static asmlinkage long antirpe_sys_mount(const struct pt_regs *regs)
{
	const char __user *udev = (const char __user *)regs->regs[0];
	const char __user *udir = (const char __user *)regs->regs[1];
	unsigned long flags = regs->regs[3];
	char dev[128] = { 0 };
	char dir[256] = { 0 };

	if (unlikely(!orig_mount))
		return -ENOSYS;

	if (!g_ar_cfg.enable_mount_guard || antirpe_is_trusted_mount_caller(current))
		return orig_mount(regs);

	/* Ignore pure remount/propagation flags without a block device source. */
	if ((flags & (MS_BIND | MS_MOVE | MS_PRIVATE | MS_SHARED | MS_SLAVE | MS_UNBINDABLE)) &&
	    !(flags & MS_BIND))
		return orig_mount(regs);

	if (udev && strncpy_from_user(dev, udev, sizeof(dev) - 1) < 0)
		return orig_mount(regs);
	if (udir && strncpy_from_user(dir, udir, sizeof(dir) - 1) < 0)
		return orig_mount(regs);

	if (is_raw_block_source(dev) && is_private_remount_target(dir)) {
		atomic64_inc(&g_ar_stats.mountdata_neutralized);
		ar_dbg("mountdata detected: %s -> %s (tgid=%d mode=%d)\n",
		       dev, dir, current->tgid, g_ar_cfg.mountdata_mode);

		if (g_ar_cfg.mountdata_mode == ANTIRPE_MOUNT_AUDIT)
			return orig_mount(regs);

		if (g_ar_cfg.mountdata_mode == ANTIRPE_MOUNT_SANITIZED_BIND) {
			const char *safe_src = pick_sanitized_source(dev);
			int berr = do_sanitized_bind(safe_src, dir);

			if (berr == 0) {
				record_redirected_mount(dir, dev);
				return 0;
			}
			ar_dbg("sanitized bind fallback to -EBUSY (err=%d)\n", berr);
		}
		/* Return realistic Linux block-device-already-mounted conflict. */
		return -EBUSY;
	}

	return orig_mount(regs);
}

static asmlinkage long antirpe_sys_move_mount(const struct pt_regs *regs)
{
	const char __user *uto = (const char __user *)regs->regs[3];
	char dst[256] = { 0 };

	if (unlikely(!orig_move_mount))
		return -ENOSYS;

	if (!g_ar_cfg.enable_mount_guard || antirpe_is_trusted_mount_caller(current))
		return orig_move_mount(regs);

	if (uto && strncpy_from_user(dst, uto, sizeof(dst) - 1) > 0 &&
	    is_private_remount_target(dst)) {
		atomic64_inc(&g_ar_stats.mountdata_neutralized);
		ar_dbg("move_mount neutralized -> %s (tgid=%d)\n", dst, current->tgid);
		return -EBUSY;
	}

	return orig_move_mount(regs);
}

int antirpe_mount_init(void)
{
	if (!g_ar_cfg.enable_mount_guard)
		return 0;

	path_mount_fn = (ar_path_mount_t)antirpe_resolve_func_symbol("path_mount");
	antirpe_syscall_hook(__NR_mount, antirpe_sys_mount, &orig_mount);
#ifdef __NR_move_mount
	antirpe_syscall_hook(__NR_move_mount, antirpe_sys_move_mount, &orig_move_mount);
#endif
	return 0;
}

void antirpe_mount_exit(void)
{
	if (!g_ar_cfg.enable_mount_guard)
		return;

	antirpe_syscall_unhook(__NR_mount);
#ifdef __NR_move_mount
	antirpe_syscall_unhook(__NR_move_mount);
#endif
}
