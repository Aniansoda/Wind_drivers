/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_FOPS_H
#define _ANTIRPE_FOPS_H

#include <linux/fs.h>
#include <linux/types.h>
#include <linux/rcupdate.h>
#include <linux/hashtable.h>
#include <linux/atomic.h>

enum antirpe_file_kind {
	AR_FILE_NONE = 0,
	AR_FILE_DRM_DECOY,
	AR_FILE_PROC_MEM,
	AR_FILE_PROC_PMICWD,
	AR_FILE_PROC_MODULES,
	AR_FILE_PROC_KALLSYMS,
	AR_FILE_PROC_KCORE,
	AR_FILE_PROC_CMDLINE,
	AR_FILE_PROC_BOOTCONFIG,
	AR_FILE_PROC_MOUNTINFO,
	AR_FILE_DEV_MEM,
	AR_FILE_DEV_KMEM,
	AR_FILE_DEV_KMSG,
	AR_FILE_KPROBES_LIST,
};

struct antirpe_file_ctx;
typedef void (*antirpe_ctx_dtor_t)(struct antirpe_file_ctx *ctx);

struct antirpe_file_ctx {
	struct hlist_node node;
	struct rcu_head rcu;
	struct file *file;
	const struct file_operations *orig_fops;
	struct file_operations wrapped_fops;
	enum antirpe_file_kind kind;

	/* Target pid/tgid (for /proc/<pid>/mem or shadowed DRM fds). */
	pid_t target_tgid;
	int target_fd;
	pid_t owner_tgid;

	/* Optional cached virtual view for small filtered /proc files. */
	char *virt_buf;
	size_t virt_len;
	bool virt_ready;
	struct mutex lock;

	/* Arbitrary per-kind state (e.g. DRM decoy metadata, kcore vaddr map). */
	void *priv;
	antirpe_ctx_dtor_t priv_dtor;

	atomic_t refcnt;
	bool released;
};

/*
 * Wrap a single struct file instance by cloning its file_operations struct.
 * Global kernel .rodata file_operations tables are NEVER modified.
 * Caller holds a reference to `file` (e.g. from fget()).
 */
struct antirpe_file_ctx *antirpe_fops_wrap(struct file *file,
					   enum antirpe_file_kind kind,
					   const struct file_operations *overrides,
					   void *priv,
					   antirpe_ctx_dtor_t priv_dtor);

struct antirpe_file_ctx *antirpe_fops_lookup(struct file *file);
struct antirpe_file_ctx *antirpe_fops_get(struct file *file);
void antirpe_fops_put(struct antirpe_file_ctx *ctx);
bool antirpe_fops_is_wrapped(struct file *file, enum antirpe_file_kind kind);
bool antirpe_fops_find_drm_shadow(pid_t owner_tgid, int local_fd,
				  pid_t *target_tgid, int *target_fd);
void antirpe_fops_record_fd_tag(struct antirpe_file_ctx *ctx, int local_fd);

/* Check path-based classification after openat/openat2 succeeds. */
int antirpe_fops_classify_and_wrap_fd(int fd);

/* Helper to build a generic virtual snapshot buffer safely once per open. */
typedef int (*antirpe_virt_fill_t)(struct antirpe_file_ctx *ctx,
				   char **out_buf, size_t *out_len);
ssize_t antirpe_fops_virt_read(struct file *file, char __user *buf, size_t count,
			       loff_t *ppos, antirpe_virt_fill_t filler);
ssize_t antirpe_fops_virt_read_iter(struct kiocb *iocb, struct iov_iter *to,
				    antirpe_virt_fill_t filler);

#endif /* _ANTIRPE_FOPS_H */
