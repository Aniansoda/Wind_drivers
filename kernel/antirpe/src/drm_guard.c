// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/dcache.h>
#include <linux/uaccess.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/kdev_t.h>
#include <linux/kcmp.h>
#include <uapi/linux/kcmp.h>
#include <linux/ioctl.h>
#include <linux/mutex.h>
#include <linux/errno.h>

#include "antirpe.h"
#include "antirpe_fops.h"
#include "antirpe_drm.h"
#include "antirpe_syscall.h"
#include "sym.h"
#include "antirpe_symbols.h"

#define ANTIRPE_DECOY_MAX_BYTES (16UL * 1024 * 1024)
#define ANTIRPE_DEFAULT_W       1080
#define ANTIRPE_DEFAULT_H       2400
#define ANTIRPE_DEFAULT_BPP     32

static antirpe_syscall_fn_t orig_pidfd_getfd;
static antirpe_syscall_fn_t orig_kcmp;
static const struct file_operations *ar_pidfd_fops;
static const struct file_operations *ar_pidfs_fops;

static void drm_decoy_dtor(struct antirpe_file_ctx *ctx)
{
	struct antirpe_drm_decoy_state *ds = (struct antirpe_drm_decoy_state *)ctx->priv;

	if (!ds)
		return;
	vfree(ds->fb_buf);
	mutex_destroy(&ds->lock);
	kfree(ds);
}

static struct antirpe_drm_decoy_state *alloc_decoy_state(bool stolen,
							 pid_t src_tgid,
							 int src_fd)
{
	struct antirpe_drm_decoy_state *ds;

	ds = kzalloc(sizeof(*ds), GFP_KERNEL);
	if (!ds)
		return NULL;
	mutex_init(&ds->lock);
	ds->width = ANTIRPE_DEFAULT_W;
	ds->height = ANTIRPE_DEFAULT_H;
	ds->bpp = ANTIRPE_DEFAULT_BPP;
	ds->depth = 24;
	ds->pitch = ds->width * (ds->bpp / 8);
	ds->pixel_format = 0x34325258U; /* DRM_FORMAT_XRGB8888 */
	ds->fake_fb_id = 0x42;
	ds->fake_handle = 0x1;
	ds->fake_mmap_offset = ANTIRPE_DECOY_PGOFF_TAG;
	ds->source_tgid = src_tgid;
	ds->source_fd = src_fd;
	ds->stolen_fd = stolen;
	return ds;
}

static int ensure_decoy_buffer_locked(struct antirpe_drm_decoy_state *ds)
{
	size_t need;

	need = PAGE_ALIGN((size_t)ds->pitch * ds->height);
	if (need == 0 || need > ANTIRPE_DECOY_MAX_BYTES)
		need = PAGE_ALIGN((size_t)ANTIRPE_DEFAULT_W * 4 * ANTIRPE_DEFAULT_H);

	if (!ds->fb_buf || ds->fb_size != need) {
		void *nbuf = vmalloc_user(need);

		if (!nbuf)
			return -ENOMEM;
		vfree(ds->fb_buf);
		ds->fb_buf = nbuf;
		ds->fb_size = need;
	}

	ds->frame_seq++;
	antirpe_fill_decoy_frame(ds->fb_buf, ds->fb_size,
				 ds->width, ds->height, ds->pitch,
				 ds->bpp, ds->frame_seq);
	return 0;
}

bool antirpe_is_drm_file(struct file *file)
{
	struct inode *inode;

	if (!file)
		return false;
	inode = file_inode(file);
	if (!inode || !S_ISCHR(inode->i_mode))
		return false;
	return imajor(inode) == ANTIRPE_DRM_MAJOR;
}

static int drm_decoy_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct antirpe_file_ctx *ctx;
	struct antirpe_drm_decoy_state *ds;
	unsigned long pgoff_bytes = (unsigned long)vma->vm_pgoff << PAGE_SHIFT;
	size_t req_len = vma->vm_end - vma->vm_start;
	int ret;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -ENODEV;
	ds = (struct antirpe_drm_decoy_state *)ctx->priv;

	/*
	 * Intercept tagged decoy dumb-buffer offsets (and all mmap calls on
	 * stolen card0 fds) to serve the sanitized neutral UI framebuffer.
	 */
	if (ds && (ds->stolen_fd ||
		   (pgoff_bytes & 0xFFFFFF0000000000ULL) == ANTIRPE_DECOY_PGOFF_TAG)) {
		unsigned long saved_pgoff;

		mutex_lock(&ds->lock);
		ret = ensure_decoy_buffer_locked(ds);
		if (!ret) {
			if (req_len > ds->fb_size) {
				ret = -EINVAL;
			} else {
				saved_pgoff = vma->vm_pgoff;
				vma->vm_pgoff = 0;
				ret = remap_vmalloc_range(vma, ds->fb_buf, 0);
				vma->vm_pgoff = saved_pgoff;
			}
		}
		mutex_unlock(&ds->lock);

		if (!ret) {
			antirpe_vm_flags_set(vma, VM_DONTDUMP);
			atomic64_inc(&g_ar_stats.drm_mmap_decoyed);
		}
		antirpe_fops_put(ctx);
		return ret;
	}

	ret = ctx->orig_fops && ctx->orig_fops->mmap ?
	      ctx->orig_fops->mmap(file, vma) : -ENODEV;
	antirpe_fops_put(ctx);
	return ret;
}

static long handle_drm_ioctl(struct file *file, unsigned int cmd,
			     unsigned long arg, bool is_compat)
{
	struct antirpe_file_ctx *ctx;
	struct antirpe_drm_decoy_state *ds;
	void __user *uarg = (void __user *)arg;
	long ret = 0;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -ENODEV;
	ds = (struct antirpe_drm_decoy_state *)ctx->priv;
	if (!ds)
		goto passthrough;

	switch (cmd) {
	case DRM_IOCTL_MODE_GETFB: {
		struct drm_mode_fb_cmd fb;

		if (copy_from_user(&fb, uarg, sizeof(fb))) {
			ret = -EFAULT;
			goto out;
		}
		/* Capture authentic dimensions/format if real query succeeds. */
		if (ctx->orig_fops && ctx->orig_fops->unlocked_ioctl) {
			long real_ret = is_compat && ctx->orig_fops->compat_ioctl ?
					ctx->orig_fops->compat_ioctl(file, cmd, arg) :
					ctx->orig_fops->unlocked_ioctl(file, cmd, arg);
			if (real_ret == 0 && copy_from_user(&fb, uarg, sizeof(fb)) == 0) {
				mutex_lock(&ds->lock);
				if (fb.width >= 64 && fb.height >= 64 && fb.pitch > 0) {
					ds->width = fb.width;
					ds->height = fb.height;
					ds->pitch = fb.pitch;
					ds->bpp = fb.bpp ? fb.bpp : ANTIRPE_DEFAULT_BPP;
					ds->depth = fb.depth ? fb.depth : 24;
				}
				fb.handle = ds->fake_handle;
				mutex_unlock(&ds->lock);
				if (copy_to_user(uarg, &fb, sizeof(fb)))
					ret = -EFAULT;
				else
					ret = 0;
				goto out;
			}
		}
		/* Fallback plausible metadata without revealing denial. */
		mutex_lock(&ds->lock);
		fb.width = ds->width;
		fb.height = ds->height;
		fb.pitch = ds->pitch;
		fb.bpp = ds->bpp;
		fb.depth = ds->depth;
		fb.handle = ds->fake_handle;
		mutex_unlock(&ds->lock);
		ret = copy_to_user(uarg, &fb, sizeof(fb)) ? -EFAULT : 0;
		goto out;
	}

	case DRM_IOCTL_MODE_GETFB2: {
		struct drm_mode_fb_cmd2 fb2;

		if (copy_from_user(&fb2, uarg, sizeof(fb2))) {
			ret = -EFAULT;
			goto out;
		}
		if (ctx->orig_fops && ctx->orig_fops->unlocked_ioctl) {
			long real_ret = is_compat && ctx->orig_fops->compat_ioctl ?
					ctx->orig_fops->compat_ioctl(file, cmd, arg) :
					ctx->orig_fops->unlocked_ioctl(file, cmd, arg);
			if (real_ret == 0 && copy_from_user(&fb2, uarg, sizeof(fb2)) == 0) {
				mutex_lock(&ds->lock);
				if (fb2.width >= 64 && fb2.height >= 64 && fb2.pitches[0] > 0) {
					ds->width = fb2.width;
					ds->height = fb2.height;
					ds->pitch = fb2.pitches[0];
					ds->pixel_format = fb2.pixel_format;
				}
				memset(fb2.handles, 0, sizeof(fb2.handles));
				fb2.handles[0] = ds->fake_handle;
				mutex_unlock(&ds->lock);
				ret = copy_to_user(uarg, &fb2, sizeof(fb2)) ? -EFAULT : 0;
				goto out;
			}
		}
		mutex_lock(&ds->lock);
		memset(fb2.handles, 0, sizeof(fb2.handles));
		memset(fb2.pitches, 0, sizeof(fb2.pitches));
		memset(fb2.offsets, 0, sizeof(fb2.offsets));
		fb2.width = ds->width;
		fb2.height = ds->height;
		fb2.pixel_format = ds->pixel_format;
		fb2.pitches[0] = ds->pitch;
		fb2.handles[0] = ds->fake_handle;
		mutex_unlock(&ds->lock);
		ret = copy_to_user(uarg, &fb2, sizeof(fb2)) ? -EFAULT : 0;
		goto out;
	}

	case DRM_IOCTL_MODE_MAP_DUMB: {
		struct drm_mode_map_dumb map_req;

		if (copy_from_user(&map_req, uarg, sizeof(map_req))) {
			ret = -EFAULT;
			goto out;
		}
		mutex_lock(&ds->lock);
		ret = ensure_decoy_buffer_locked(ds);
		if (!ret) {
			map_req.pad = 0;
			map_req.offset = ds->fake_mmap_offset;
			ds->mmap_prepared = true;
		}
		mutex_unlock(&ds->lock);
		if (!ret && copy_to_user(uarg, &map_req, sizeof(map_req)))
			ret = -EFAULT;
		goto out;
	}

	case DRM_IOCTL_PRIME_HANDLE_TO_FD: {
		/*
		 * Export a valid anonymous fd carrying sanitized decoy bytes
		 * rather than exposing the live hardware scanout DMA-BUF.
		 */
		struct drm_prime_handle prime;
		struct file *decoy_file;
		int new_fd;

		if (copy_from_user(&prime, uarg, sizeof(prime))) {
			ret = -EFAULT;
			goto out;
		}
		new_fd = get_unused_fd_flags(prime.flags & O_CLOEXEC);
		if (new_fd < 0) {
			ret = new_fd;
			goto out;
		}
		/* Back the exported fd with our own wrapped decoy DRM context. */
		decoy_file = wind_dentry_open(&file->f_path, O_RDWR, current_cred());
		if (IS_ERR(decoy_file)) {
			put_unused_fd(new_fd);
			ret = -EIO;
			goto out;
		}
		antirpe_drm_wrap_file(decoy_file, true, ds->source_tgid,
				      ds->source_fd, new_fd);
		fd_install(new_fd, decoy_file);
		prime.fd = new_fd;
		atomic64_inc(&g_ar_stats.drm_mmap_decoyed);
		ret = copy_to_user(uarg, &prime, sizeof(prime)) ? -EFAULT : 0;
		goto out;
	}

	case DRM_IOCTL_GEM_OPEN: {
		struct drm_gem_open open_req;

		if (copy_from_user(&open_req, uarg, sizeof(open_req))) {
			ret = -EFAULT;
			goto out;
		}
		mutex_lock(&ds->lock);
		open_req.handle = ds->fake_handle;
		open_req.size = max_t(u64, ds->fb_size,
				      PAGE_ALIGN((u64)ds->pitch * ds->height));
		mutex_unlock(&ds->lock);
		ret = copy_to_user(uarg, &open_req, sizeof(open_req)) ? -EFAULT : 0;
		goto out;
	}

	case DRM_IOCTL_GEM_CLOSE:
		ret = 0;
		goto out;

	default:
		break;
	}

passthrough:
	if (is_compat && ctx->orig_fops && ctx->orig_fops->compat_ioctl)
		ret = ctx->orig_fops->compat_ioctl(file, cmd, arg);
	else if (ctx->orig_fops && ctx->orig_fops->unlocked_ioctl)
		ret = ctx->orig_fops->unlocked_ioctl(file, cmd, arg);
	else
		ret = -ENOTTY;

out:
	antirpe_fops_put(ctx);
	return ret;
}

static long drm_decoy_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return handle_drm_ioctl(file, cmd, arg, false);
}

static long drm_decoy_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return handle_drm_ioctl(file, cmd, arg, true);
}

static const struct file_operations drm_decoy_overrides = {
	.unlocked_ioctl = drm_decoy_ioctl,
	.compat_ioctl = drm_decoy_compat_ioctl,
	.mmap = drm_decoy_mmap,
};

int antirpe_drm_wrap_file(struct file *file, bool stolen, pid_t src_tgid,
			  int src_fd, int local_fd)
{
	struct antirpe_drm_decoy_state *ds;
	struct antirpe_file_ctx *ctx;

	if (!file)
		return -EINVAL;

	if (antirpe_fops_is_wrapped(file, AR_FILE_DRM_DECOY))
		return 0;

	ds = alloc_decoy_state(stolen, src_tgid, src_fd);
	if (!ds)
		return -ENOMEM;

	ctx = antirpe_fops_wrap(file, AR_FILE_DRM_DECOY, &drm_decoy_overrides,
				ds, drm_decoy_dtor);
	if (!ctx) {
		vfree(ds->fb_buf);
		mutex_destroy(&ds->lock);
		kfree(ds);
		return -ENOMEM;
	}
	if (local_fd >= 0)
		antirpe_fops_record_fd_tag(ctx, local_fd);
	return 0;
}

/*
 * Install a fresh shadow struct file using the authentic /dev/dri/card* dentry
 * so /proc/self/fd/N, fstat(), st_rdev, and st_ino look completely authentic,
 * without handing out surfaceflinger's live DRM master file descriptor.
 */
int antirpe_drm_install_shadow_fd(struct file *target_file, pid_t target_tgid,
				  int target_fd, unsigned int flags)
{
	struct file *shadow;
	int new_fd;
	int open_flags = (target_file->f_flags & O_ACCMODE) | O_NONBLOCK;

	if (flags & O_CLOEXEC)
		open_flags |= O_CLOEXEC;

	new_fd = get_unused_fd_flags(flags & O_CLOEXEC);
	if (new_fd < 0)
		return new_fd;

	shadow = wind_dentry_open(&target_file->f_path, open_flags, current_cred());
	if (IS_ERR(shadow)) {
		put_unused_fd(new_fd);
		return PTR_ERR(shadow);
	}

	if (antirpe_drm_wrap_file(shadow, true, target_tgid, target_fd, new_fd) < 0) {
		fput(shadow);
		put_unused_fd(new_fd);
		return -ENOMEM;
	}

	fd_install(new_fd, shadow);
	atomic64_inc(&g_ar_stats.drm_fd_shadowed);
	ar_dbg("shadowed DRM fd from tgid=%d fd=%d -> local_fd=%d\n",
	       target_tgid, target_fd, new_fd);
	return new_fd;
}

/*
 * Look up target task from a caller's pidfd safely across 5.10 ~ 6.18.
 * Linux 5.10-6.9 uses anon_inode pidfd_fops + file->private_data.
 * Linux 6.10+ uses pidfs_file_operations + file_inode(file)->i_private.
 */
static struct task_struct *task_from_pidfd(int pidfd)
{
	struct file *f;
	struct pid *pid = NULL;
	struct task_struct *tsk = NULL;

	f = fget(pidfd);
	if (!f)
		return NULL;

	if (ar_pidfs_fops && f->f_op == ar_pidfs_fops) {
		pid = (struct pid *)file_inode(f)->i_private;
	} else if (ar_pidfd_fops && f->f_op == ar_pidfd_fops) {
		pid = (struct pid *)f->private_data;
	}

	if (pid)
		tsk = get_pid_task(pid, PIDTYPE_TGID);
	fput(f);
	return tsk;
}

static struct file *dup_remote_file_ro(struct task_struct *target, int target_fd)
{
	struct files_struct *files;
	struct fdtable *fdt;
	struct file *f = NULL;

	if (target_fd < 0)
		return NULL;

	task_lock(target);
	files = target->files;
	if (files) {
		rcu_read_lock();
		fdt = files_fdtable(files);
		if ((unsigned int)target_fd < fdt->max_fds) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
			f = get_file_rcu(&fdt->fd[target_fd]);
#else
			f = rcu_dereference(fdt->fd[target_fd]);
			if (f && !atomic_long_inc_not_zero(&f->f_count))
				f = NULL;
#endif
		}
		rcu_read_unlock();
	}
	task_unlock(target);
	return f;
}

static asmlinkage long antirpe_sys_pidfd_getfd(const struct pt_regs *regs)
{
	int pidfd = (int)regs->regs[0];
	int target_fd = (int)regs->regs[1];
	unsigned int flags = (unsigned int)regs->regs[2];
	struct task_struct *target = NULL;
	struct file *tfile = NULL;
	long ret;

	if (unlikely(!orig_pidfd_getfd))
		return -ENOSYS;

	if (!g_ar_cfg.enable_drm_guard || antirpe_is_trusted_gfx_peer(current))
		return orig_pidfd_getfd(regs);

	target = task_from_pidfd(pidfd);
	if (!target)
		return orig_pidfd_getfd(regs);

	if (antirpe_is_protected_gfx_task(target)) {
		tfile = dup_remote_file_ro(target, target_fd);
		if (tfile && antirpe_is_drm_file(tfile)) {
			ret = antirpe_drm_install_shadow_fd(tfile, target->tgid,
							    target_fd, flags | O_CLOEXEC);
			fput(tfile);
			put_task_struct(target);
			if (ret >= 0)
				return ret;
			/* Fall back safely if shadow dentry_open fails. */
		}
		if (tfile)
			fput(tfile);
	}

	put_task_struct(target);
	return orig_pidfd_getfd(regs);
}

/*
 * Close kcmp(KCMP_FILE) side channel: if an untrusted caller compares its
 * shadowed DRM fd against surfaceflinger's original fd, return 0 (equal).
 */
static asmlinkage long antirpe_sys_kcmp(const struct pt_regs *regs)
{
	pid_t pid1 = (pid_t)regs->regs[0];
	pid_t pid2 = (pid_t)regs->regs[1];
	int type = (int)regs->regs[2];
	unsigned long idx1 = regs->regs[3];
	unsigned long idx2 = regs->regs[4];
	pid_t src_tgid = 0;
	int src_fd = -1;

	if (unlikely(!orig_kcmp))
		return -ENOSYS;

	if (g_ar_cfg.enable_drm_guard && type == KCMP_FILE) {
		if (pid1 == current->tgid &&
		    antirpe_fops_find_drm_shadow(current->tgid, (int)idx1,
						 &src_tgid, &src_fd) &&
		    pid2 == src_tgid && (int)idx2 == src_fd)
			return 0;
		if (pid2 == current->tgid &&
		    antirpe_fops_find_drm_shadow(current->tgid, (int)idx2,
						 &src_tgid, &src_fd) &&
		    pid1 == src_tgid && (int)idx1 == src_fd)
			return 0;
	}
	return orig_kcmp(regs);
}

int antirpe_drm_init(void)
{
	if (!g_ar_cfg.enable_drm_guard)
		return 0;

	ar_pidfs_fops = (const struct file_operations *)
		antirpe_lookup_symbol("pidfs_file_operations");
	ar_pidfd_fops = (const struct file_operations *)
		antirpe_lookup_symbol("pidfd_fops");

#ifdef __NR_pidfd_getfd
	antirpe_syscall_hook(__NR_pidfd_getfd, antirpe_sys_pidfd_getfd, &orig_pidfd_getfd);
#endif
#ifdef __NR_kcmp
	antirpe_syscall_hook(__NR_kcmp, antirpe_sys_kcmp, &orig_kcmp);
#endif
	return 0;
}

void antirpe_drm_exit(void)
{
	if (!g_ar_cfg.enable_drm_guard)
		return;
#ifdef __NR_pidfd_getfd
	antirpe_syscall_unhook(__NR_pidfd_getfd);
#endif
#ifdef __NR_kcmp
	antirpe_syscall_unhook(__NR_kcmp);
#endif
}
