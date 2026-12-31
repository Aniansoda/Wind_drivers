// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/kdev_t.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/hash.h>
#include <linux/spinlock.h>
#include <linux/delay.h>
#include <linux/rcupdate.h>
#include <linux/dcache.h>

#include "antirpe.h"
#include "antirpe_fops.h"
#include "antirpe_drm.h"
#include "antirpe_memguard.h"
#include "antirpe_lpe_guard.h"
#include "antirpe_syscall.h"

#define FOPS_HASH_BITS 8

static DEFINE_HASHTABLE(fops_ctx_table, FOPS_HASH_BITS);
static DEFINE_SPINLOCK(fops_table_lock);
static atomic_t active_wrapped_files = ATOMIC_INIT(0);

static antirpe_syscall_fn_t orig_openat;
static antirpe_syscall_fn_t orig_openat2;

static inline unsigned long file_hash_key(struct file *file)
{
	return (unsigned long)file;
}

static void ctx_free_rcu(struct rcu_head *head)
{
	struct antirpe_file_ctx *ctx = container_of(head, struct antirpe_file_ctx, rcu);

	if (ctx->priv && ctx->priv_dtor)
		ctx->priv_dtor(ctx);
	kvfree(ctx->virt_buf);
	mutex_destroy(&ctx->lock);
	kfree(ctx);
	atomic_dec(&active_wrapped_files);
}

void antirpe_fops_put(struct antirpe_file_ctx *ctx)
{
	if (!ctx)
		return;
	if (atomic_dec_and_test(&ctx->refcnt))
		call_rcu(&ctx->rcu, ctx_free_rcu);
}

static struct antirpe_file_ctx *lookup_locked(struct file *file)
{
	struct antirpe_file_ctx *ctx;

	hash_for_each_possible_rcu(fops_ctx_table, ctx, node, file_hash_key(file)) {
		if (ctx->file == file && !ctx->released)
			return ctx;
	}
	return NULL;
}

struct antirpe_file_ctx *antirpe_fops_lookup(struct file *file)
{
	struct antirpe_file_ctx *ctx;

	if (!file)
		return NULL;
	rcu_read_lock();
	ctx = lookup_locked(file);
	rcu_read_unlock();
	return ctx;
}

struct antirpe_file_ctx *antirpe_fops_get(struct file *file)
{
	struct antirpe_file_ctx *ctx;

	if (!file)
		return NULL;
	rcu_read_lock();
	ctx = lookup_locked(file);
	if (ctx && !atomic_inc_not_zero(&ctx->refcnt))
		ctx = NULL;
	rcu_read_unlock();
	return ctx;
}

bool antirpe_fops_is_wrapped(struct file *file, enum antirpe_file_kind kind)
{
	struct antirpe_file_ctx *ctx;
	bool match = false;

	if (!file)
		return false;
	rcu_read_lock();
	ctx = lookup_locked(file);
	if (ctx && (kind == AR_FILE_NONE || ctx->kind == kind))
		match = true;
	rcu_read_unlock();
	return match;
}

void antirpe_fops_record_fd_tag(struct antirpe_file_ctx *ctx, int local_fd)
{
	if (!ctx)
		return;
	ctx->owner_tgid = current->tgid;
	ctx->target_fd = local_fd;
}

bool antirpe_fops_find_drm_shadow(pid_t owner_tgid, int local_fd,
				  pid_t *target_tgid, int *target_fd)
{
	struct antirpe_file_ctx *ctx;
	struct antirpe_drm_decoy_state *ds;
	int bkt;
	bool found = false;

	rcu_read_lock();
	hash_for_each_rcu(fops_ctx_table, bkt, ctx, node) {
		if (ctx->released || ctx->kind != AR_FILE_DRM_DECOY)
			continue;
		if (ctx->owner_tgid != owner_tgid || ctx->target_fd != local_fd)
			continue;
		ds = (struct antirpe_drm_decoy_state *)ctx->priv;
		if (ds && ds->stolen_fd) {
			if (target_tgid)
				*target_tgid = ds->source_tgid;
			if (target_fd)
				*target_fd = ds->source_fd;
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static int antirpe_wrap_release(struct inode *inode, struct file *file)
{
	struct antirpe_file_ctx *ctx = NULL;
	const struct file_operations *orig_fops = NULL;
	unsigned long flags;
	int ret = 0;

	spin_lock_irqsave(&fops_table_lock, flags);
	hash_for_each_possible(fops_ctx_table, ctx, node, file_hash_key(file)) {
		if (ctx->file == file) {
			ctx->released = true;
			hash_del_rcu(&ctx->node);
			orig_fops = ctx->orig_fops;
			break;
		}
		ctx = NULL;
	}
	spin_unlock_irqrestore(&fops_table_lock, flags);

	if (ctx) {
		/* Restore original f_op before invoking original release handler. */
		WRITE_ONCE(file->f_op, orig_fops);
		if (orig_fops && orig_fops->release)
			ret = orig_fops->release(inode, file);
		antirpe_fops_put(ctx);
		return ret;
	}

	return 0;
}

struct antirpe_file_ctx *antirpe_fops_wrap(struct file *file,
					   enum antirpe_file_kind kind,
					   const struct file_operations *overrides,
					   void *priv,
					   antirpe_ctx_dtor_t priv_dtor)
{
	struct antirpe_file_ctx *ctx, *existing;
	const struct file_operations *orig;
	unsigned long flags;

	if (!file || !file->f_op || !overrides)
		return NULL;

	/* Avoid double-wrapping an already wrapped struct file. */
	if (antirpe_fops_is_wrapped(file, AR_FILE_NONE))
		return NULL;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return NULL;

	orig = READ_ONCE(file->f_op);
	ctx->file = file;
	ctx->orig_fops = orig;
	ctx->kind = kind;
	ctx->priv = priv;
	ctx->priv_dtor = priv_dtor;
	ctx->owner_tgid = current->tgid;
	ctx->target_fd = -1;
	mutex_init(&ctx->lock);
	atomic_set(&ctx->refcnt, 1);

	/* Clone full original file_operations so unoverridden ops behave identically. */
	memcpy(&ctx->wrapped_fops, orig, sizeof(struct file_operations));
	if (overrides->llseek)
		ctx->wrapped_fops.llseek = overrides->llseek;
	if (overrides->read)
		ctx->wrapped_fops.read = overrides->read;
	if (overrides->write)
		ctx->wrapped_fops.write = overrides->write;
	if (overrides->read_iter)
		ctx->wrapped_fops.read_iter = overrides->read_iter;
	if (overrides->write_iter)
		ctx->wrapped_fops.write_iter = overrides->write_iter;
	if (overrides->unlocked_ioctl)
		ctx->wrapped_fops.unlocked_ioctl = overrides->unlocked_ioctl;
	if (overrides->compat_ioctl)
		ctx->wrapped_fops.compat_ioctl = overrides->compat_ioctl;
	if (overrides->mmap)
		ctx->wrapped_fops.mmap = overrides->mmap;
	ctx->wrapped_fops.release = antirpe_wrap_release;

	spin_lock_irqsave(&fops_table_lock, flags);
	existing = lookup_locked(file);
	if (existing) {
		spin_unlock_irqrestore(&fops_table_lock, flags);
		mutex_destroy(&ctx->lock);
		kfree(ctx);
		return NULL;
	}
	atomic_inc(&active_wrapped_files);
	hash_add_rcu(fops_ctx_table, &ctx->node, file_hash_key(file));
	/* Swap f_op ONLY on this heap struct file instance, never global .rodata. */
	smp_wmb();
	WRITE_ONCE(file->f_op, &ctx->wrapped_fops);
	spin_unlock_irqrestore(&fops_table_lock, flags);

	return ctx;
}

ssize_t antirpe_fops_virt_read(struct file *file, char __user *buf, size_t count,
			       loff_t *ppos, antirpe_virt_fill_t filler)
{
	struct antirpe_file_ctx *ctx;
	ssize_t ret;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;

	mutex_lock(&ctx->lock);
	if (!ctx->virt_ready) {
		char *kbuf = NULL;
		size_t klen = 0;
		int err = filler(ctx, &kbuf, &klen);

		if (err) {
			mutex_unlock(&ctx->lock);
			antirpe_fops_put(ctx);
			return err;
		}
		ctx->virt_buf = kbuf;
		ctx->virt_len = klen;
		ctx->virt_ready = true;
	}

	ret = simple_read_from_buffer(buf, count, ppos, ctx->virt_buf, ctx->virt_len);
	mutex_unlock(&ctx->lock);
	antirpe_fops_put(ctx);
	return ret;
}

ssize_t antirpe_fops_virt_read_iter(struct kiocb *iocb, struct iov_iter *to,
				    antirpe_virt_fill_t filler)
{
	struct file *file = iocb->ki_filp;
	struct antirpe_file_ctx *ctx;
	size_t avail, copied;
	loff_t pos = iocb->ki_pos;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;

	mutex_lock(&ctx->lock);
	if (!ctx->virt_ready) {
		char *kbuf = NULL;
		size_t klen = 0;
		int err = filler(ctx, &kbuf, &klen);

		if (err) {
			mutex_unlock(&ctx->lock);
			antirpe_fops_put(ctx);
			return err;
		}
		ctx->virt_buf = kbuf;
		ctx->virt_len = klen;
		ctx->virt_ready = true;
	}

	if (pos < 0 || (size_t)pos >= ctx->virt_len) {
		mutex_unlock(&ctx->lock);
		antirpe_fops_put(ctx);
		return 0;
	}
	avail = ctx->virt_len - (size_t)pos;
	if (avail > iov_iter_count(to))
		avail = iov_iter_count(to);

	copied = copy_to_iter(ctx->virt_buf + pos, avail, to);
	if (copied)
		iocb->ki_pos = pos + copied;

	mutex_unlock(&ctx->lock);
	antirpe_fops_put(ctx);
	return (ssize_t)copied;
}

/* Parse decimal PID from "/proc/<pid>/mem". */
static bool parse_proc_pid_mem(const char *path, pid_t *pid_out)
{
	const char *p, *end;
	long pid = 0;

	if (strncmp(path, "/proc/", 6) != 0)
		return false;
	p = path + 6;
	end = p;
	while (*end >= '0' && *end <= '9') {
		pid = pid * 10 + (*end - '0');
		if (pid > INT_MAX)
			return false;
		end++;
	}
	if (end == p)
		return false;
	if (strcmp(end, "/mem") != 0)
		return false;
	if (pid_out)
		*pid_out = (pid_t)pid;
	return true;
}

static bool is_self_proc_subpath(const char *path, const char *suffix)
{
	const char *p;

	if (strncmp(path, "/proc/", 6) != 0)
		return false;
	p = path + 6;
	if (strncmp(p, "self/", 5) == 0)
		return strcmp(p + 5, suffix) == 0;
	if (strncmp(p, "thread-self/", 12) == 0)
		return strcmp(p + 12, suffix) == 0;
	while (*p >= '0' && *p <= '9')
		p++;
	if (*p != '/')
		return false;
	return strcmp(p + 1, suffix) == 0;
}

/*
 * Post-open classification using real inode/superblock/d_path rather than
 * caller-supplied path strings. Immune to relative openat, symlinks, openat2
 * resolve flags, and bind-mounted aliases.
 */
int antirpe_fops_classify_and_wrap_fd(int fd)
{
	struct file *file;
	struct inode *inode;
	unsigned long magic;
	char *path_buf;
	char *path;
	bool untrusted;
	int ret = 0;

	if (fd < 0)
		return 0;

	file = fget(fd);
	if (!file)
		return 0;

	inode = file_inode(file);
	if (!inode || !inode->i_sb)
		goto out_put;

	magic = inode->i_sb->s_magic;
	untrusted = antirpe_is_untrusted_probe_caller(current);

	/* Fast path: ignore regular files on ext4/f2fs/erofs/binder/sockets/etc. */
	if (S_ISCHR(inode->i_mode)) {
		unsigned int maj = imajor(inode);
		unsigned int min = iminor(inode);

		/* /dev/dri/card* or renderD* (DRM major 226). */
		if (g_ar_cfg.enable_drm_guard && maj == ANTIRPE_DRM_MAJOR &&
		    !antirpe_is_trusted_gfx_peer(current)) {
			ret = antirpe_drm_wrap_file(file, false, 0, -1, fd);
			goto out_put;
		}
		/* /dev/mem (1,1) and /dev/kmem (1,2). */
		if (g_ar_cfg.enable_lpe_guard && maj == 1 && (min == 1 || min == 2) &&
		    untrusted) {
			ret = antirpe_lpe_wrap_devmem(file, min == 2);
			goto out_put;
		}
		/* /dev/kmsg (1,11). */
		if (g_ar_cfg.enable_sc_guard && maj == 1 && min == 11 && untrusted) {
			ret = antirpe_lpe_wrap_kmsg(file);
			goto out_put;
		}
		goto out_put;
	}

	if (magic != PROC_SUPER_MAGIC && magic != DEBUGFS_MAGIC &&
	    magic != TRACEFS_MAGIC)
		goto out_put;

	path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!path_buf)
		goto out_put;
	path = d_path(&file->f_path, path_buf, PATH_MAX);
	if (IS_ERR(path))
		goto out_free;

	if (magic == PROC_SUPER_MAGIC) {
		pid_t tpid = 0;

		if (g_ar_cfg.enable_lpe_guard && strcmp(path, "/proc/pmicwd") == 0) {
			ret = antirpe_lpe_wrap_pmicwd(file);
		} else if (g_ar_cfg.enable_mem_guard && parse_proc_pid_mem(path, &tpid)) {
			ret = antirpe_memguard_wrap_proc_mem(file, tpid);
		} else if (g_ar_cfg.enable_lpe_guard && untrusted &&
			   strcmp(path, "/proc/kcore") == 0) {
			ret = antirpe_lpe_wrap_kcore(file);
		} else if (g_ar_cfg.enable_sc_guard && untrusted &&
			   strcmp(path, "/proc/modules") == 0) {
			ret = antirpe_lpe_wrap_modules(file);
		} else if (g_ar_cfg.enable_sc_guard && untrusted &&
			   strcmp(path, "/proc/kallsyms") == 0) {
			ret = antirpe_lpe_wrap_kallsyms(file);
		} else if (g_ar_cfg.enable_lpe_guard && g_ar_cfg.spoof_bootstate &&
			   untrusted && strcmp(path, "/proc/cmdline") == 0) {
			ret = antirpe_lpe_wrap_cmdline(file);
		} else if (g_ar_cfg.enable_lpe_guard && g_ar_cfg.spoof_bootstate &&
			   untrusted && strcmp(path, "/proc/bootconfig") == 0) {
			ret = antirpe_lpe_wrap_bootconfig(file);
		} else if (g_ar_cfg.enable_mount_guard && untrusted &&
			   (strcmp(path, "/proc/mounts") == 0 ||
			    is_self_proc_subpath(path, "mountinfo") ||
			    is_self_proc_subpath(path, "mounts"))) {
			ret = antirpe_lpe_wrap_mountinfo(file);
		}
	} else if (g_ar_cfg.enable_sc_guard && untrusted) {
		if (strstr(path, "/kprobes/list") || strstr(path, "/kprobe_events"))
			ret = antirpe_lpe_wrap_kprobes(file);
	}

out_free:
	kfree(path_buf);
out_put:
	fput(file);
	return ret;
}

static asmlinkage long antirpe_sys_openat(const struct pt_regs *regs)
{
	long fd;

	if (unlikely(!orig_openat))
		return -ENOSYS;
	fd = orig_openat(regs);
	if (fd >= 0)
		antirpe_fops_classify_and_wrap_fd((int)fd);
	return fd;
}

static asmlinkage long antirpe_sys_openat2(const struct pt_regs *regs)
{
	long fd;

	if (unlikely(!orig_openat2))
		return -ENOSYS;
	fd = orig_openat2(regs);
	if (fd >= 0)
		antirpe_fops_classify_and_wrap_fd((int)fd);
	return fd;
}

int antirpe_fops_init(void)
{
	int ret;

	hash_init(fops_ctx_table);
	ret = antirpe_syscall_hook(__NR_openat, antirpe_sys_openat, &orig_openat);
	if (ret)
		return ret;
#ifdef __NR_openat2
	antirpe_syscall_hook(__NR_openat2, antirpe_sys_openat2, &orig_openat2);
#endif
	return 0;
}

void antirpe_fops_exit(void)
{
	struct antirpe_file_ctx *ctx;
	struct hlist_node *tmp;
	int bkt;
	unsigned long flags;
	int retries = 50;

	antirpe_syscall_unhook(__NR_openat);
#ifdef __NR_openat2
	antirpe_syscall_unhook(__NR_openat2);
#endif
	synchronize_rcu();

	/* Restore f_op pointers on any still-open files so release hits original ops. */
	spin_lock_irqsave(&fops_table_lock, flags);
	hash_for_each_safe(fops_ctx_table, bkt, tmp, ctx, node) {
		if (!ctx->released && ctx->file && ctx->orig_fops) {
			ctx->released = true;
			WRITE_ONCE(ctx->file->f_op, ctx->orig_fops);
			hash_del_rcu(&ctx->node);
			antirpe_fops_put(ctx);
		}
	}
	spin_unlock_irqrestore(&fops_table_lock, flags);

	/* Drain pending RCU callbacks before module text disappears. */
	rcu_barrier();
	while (atomic_read(&active_wrapped_files) > 0 && retries-- > 0) {
		msleep(10);
		rcu_barrier();
	}
}
