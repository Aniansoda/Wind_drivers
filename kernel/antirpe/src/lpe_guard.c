// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/mutex.h>

#include "antirpe.h"
#include "antirpe_fops.h"
#include "antirpe_sc.h"
#include "antirpe_lpe_guard.h"
#include "antirpe_syscall.h"
#include "sym.h"

#define AR_MAX_PROC_SNAPSHOT   (1024UL * 1024)
#define AR_MAX_KALLSYMS_SNAP   (32UL * 1024 * 1024)
#define AR_SCRUB_CHUNK         (64UL * 1024)
#define AR_MAX_KCORE_PHDRS     64

static antirpe_syscall_fn_t orig_init_module;
static antirpe_syscall_fn_t orig_finit_module;
static struct proc_dir_entry *pmicwd_honeypot_pde;
static int pmicwd_hp_enabled = 1;

/* Helper: read raw unwrapped contents via a fresh file handle to avoid recursion. */
static int read_raw_snapshot(struct file *wrapped_file, size_t max_bytes,
			     char **out_buf, size_t *out_len)
{
	struct file *raw;
	char *buf;
	size_t cap = 4096;
	size_t total = 0;
	loff_t pos = 0;

	raw = wind_dentry_open(&wrapped_file->f_path, O_RDONLY, current_cred());
	if (IS_ERR(raw))
		return PTR_ERR(raw);

	buf = vzalloc(cap + 1);
	if (!buf) {
		fput(raw);
		return -ENOMEM;
	}

	while (total < max_bytes) {
		ssize_t n;

		if (total + 4096 > cap) {
			size_t ncap = min_t(size_t, cap * 2, max_bytes);
			char *nbuf = vzalloc(ncap + 1);

			if (!nbuf) {
				vfree(buf);
				fput(raw);
				return -ENOMEM;
			}
			memcpy(nbuf, buf, total);
			vfree(buf);
			buf = nbuf;
			cap = ncap;
		}
		n = wind_kernel_read(raw, buf + total, min_t(size_t, cap - total, 4096), &pos);
		if (n < 0) {
			vfree(buf);
			fput(raw);
			return (int)n;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}

	fput(raw);
	buf[total] = '\0';
	*out_buf = buf;
	*out_len = total;
	return 0;
}

/* ---------------- /proc/pmicwd neutralization & optional honeypot ---------------- */

static bool is_benign_pmicwd_cmd(const char *kbuf, size_t len)
{
	while (len > 0 && (kbuf[len - 1] == '\n' || kbuf[len - 1] == '\r' ||
			   kbuf[len - 1] == ' '))
		len--;
	if (len == 1 && (kbuf[0] == '0' || kbuf[0] == '1' ||
			 kbuf[0] == 'v' || kbuf[0] == 'V'))
		return true;
	return false;
}

static ssize_t pmicwd_wrap_read(struct file *file, char __user *ubuf,
				size_t count, loff_t *ppos)
{
	struct antirpe_file_ctx *ctx;
	char status[32];
	int len;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;

	/* Allow authentic read for benign PMIC watchdog checks when not tainted. */
	if (antirpe_is_trusted_system_caller(current) &&
	    ctx->orig_fops && ctx->orig_fops->read) {
		ssize_t ret = ctx->orig_fops->read(file, ubuf, count, ppos);
		antirpe_fops_put(ctx);
		return ret;
	}

	atomic64_inc(&g_ar_stats.pmicwd_trapped);
	len = snprintf(status, sizeof(status), "status: %d\n", pmicwd_hp_enabled);
	antirpe_fops_put(ctx);
	return simple_read_from_buffer(ubuf, count, ppos, status, len);
}

static ssize_t pmicwd_wrap_write(struct file *file, const char __user *ubuf,
				 size_t count, loff_t *ppos)
{
	struct antirpe_file_ctx *ctx;
	char kbuf[64];
	size_t probe_len = min_t(size_t, count, sizeof(kbuf));

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;

	if (probe_len && copy_from_user(kbuf, ubuf, probe_len)) {
		antirpe_fops_put(ctx);
		return -EFAULT;
	}

	/* Allow standard 1-byte watchdog toggle/pet for trusted system daemons. */
	if (count <= 4 && is_benign_pmicwd_cmd(kbuf, probe_len) &&
	    !antirpe_is_untrusted_probe_caller(current) &&
	    ctx->orig_fops && ctx->orig_fops->write) {
		ssize_t ret = ctx->orig_fops->write(file, ubuf, count, ppos);
		antirpe_fops_put(ctx);
		return ret;
	}

	/*
	 * Swallow ktool binary R/W commands cleanly and report full write length
	 * so probes observe an apparently live driver interface without gaining
	 * arbitrary kernel memory access.
	 */
	atomic64_inc(&g_ar_stats.pmicwd_trapped);
	ar_dbg("neutralized /proc/pmicwd write len=%zu from tgid=%d\n",
	       count, current->tgid);
	*ppos += (loff_t)count;
	antirpe_fops_put(ctx);
	return (ssize_t)count;
}

static long pmicwd_wrap_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	/*
	 * Neutralize ktool ioctl commands with plausible benign success
	 * (avoiding -EPERM / -EACCES fingerprints).
	 */
	atomic64_inc(&g_ar_stats.pmicwd_trapped);
	ar_dbg("neutralized /proc/pmicwd ioctl cmd=0x%x from tgid=%d\n",
	       cmd, current->tgid);
	return 0;
}

static const struct file_operations pmicwd_overrides = {
	.read = pmicwd_wrap_read,
	.write = pmicwd_wrap_write,
	.unlocked_ioctl = pmicwd_wrap_ioctl,
	.compat_ioctl = pmicwd_wrap_ioctl,
};

int antirpe_lpe_wrap_pmicwd(struct file *file)
{
	if (!file)
		return -EINVAL;
	return antirpe_fops_wrap(file, AR_FILE_PROC_PMICWD, &pmicwd_overrides,
				 NULL, NULL) ? 0 : 0;
}

/* Optional explicit honeypot /proc/pmicwd (disabled by default to avoid anomalies). */
static ssize_t pmicwd_hp_read(struct file *file, char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char status[32];
	int len = snprintf(status, sizeof(status), "status: %d\n", pmicwd_hp_enabled);

	atomic64_inc(&g_ar_stats.pmicwd_trapped);
	return simple_read_from_buffer(ubuf, count, ppos, status, len);
}

static ssize_t pmicwd_hp_write(struct file *file, const char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	char kbuf[8];

	if (count <= 4 && copy_from_user(kbuf, ubuf, min_t(size_t, count, 4)) == 0) {
		if (kbuf[0] == '0')
			pmicwd_hp_enabled = 0;
		else if (kbuf[0] == '1')
			pmicwd_hp_enabled = 1;
	}
	atomic64_inc(&g_ar_stats.pmicwd_trapped);
	return (ssize_t)count;
}

static const struct proc_ops pmicwd_hp_ops = {
	.proc_read = pmicwd_hp_read,
	.proc_write = pmicwd_hp_write,
};

/* ---------------- /dev/mem & /dev/kmem scrubbing ---------------- */

struct devmem_priv {
	bool is_kmem;
};

static void devmem_scrub_user_buf(bool is_kmem, unsigned long start_pos,
				  char __user *ubuf, size_t total)
{
	u8 *kbuf;
	size_t done = 0;

	kbuf = kmalloc(min_t(size_t, total, AR_SCRUB_CHUNK), GFP_KERNEL);
	if (!kbuf)
		return;

	while (done < total) {
		size_t step = min_t(size_t, total - done, AR_SCRUB_CHUNK);

		if (copy_from_user(kbuf, ubuf + done, step) == 0) {
			if (is_kmem)
				antirpe_sc_scrub_kaddr(start_pos + done, kbuf, step);
			else
				antirpe_sc_scrub_paddr((phys_addr_t)(start_pos + done),
						       kbuf, step);
			if (copy_to_user(ubuf + done, kbuf, step))
				;
		}
		done += step;
	}
	kfree(kbuf);
}

static ssize_t devmem_wrap_read(struct file *file, char __user *ubuf,
				size_t count, loff_t *ppos)
{
	struct antirpe_file_ctx *ctx;
	struct devmem_priv *dp;
	loff_t start = *ppos;
	ssize_t ret;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;
	dp = (struct devmem_priv *)ctx->priv;

	ret = ctx->orig_fops && ctx->orig_fops->read ?
	      ctx->orig_fops->read(file, ubuf, count, ppos) : -EIO;
	if (ret > 0 && dp)
		devmem_scrub_user_buf(dp->is_kmem, (unsigned long)start, ubuf, (size_t)ret);

	antirpe_fops_put(ctx);
	return ret;
}

static ssize_t devmem_wrap_write(struct file *file, const char __user *ubuf,
				 size_t count, loff_t *ppos)
{
	/* Absorb raw physical/kernel memory writes cleanly without mutating RAM. */
	atomic64_inc(&g_ar_stats.phys_kcore_scrubbed);
	*ppos += (loff_t)count;
	return (ssize_t)count;
}

static void devmem_dtor(struct antirpe_file_ctx *ctx)
{
	kfree(ctx->priv);
}

static const struct file_operations devmem_overrides = {
	.read = devmem_wrap_read,
	.write = devmem_wrap_write,
};

int antirpe_lpe_wrap_devmem(struct file *file, bool is_kmem)
{
	struct devmem_priv *dp;

	if (!file)
		return -EINVAL;
	dp = kzalloc(sizeof(*dp), GFP_KERNEL);
	if (!dp)
		return -ENOMEM;
	dp->is_kmem = is_kmem;
	if (!antirpe_fops_wrap(file, is_kmem ? AR_FILE_DEV_KMEM : AR_FILE_DEV_MEM,
			       &devmem_overrides, dp, devmem_dtor)) {
		kfree(dp);
		return -ENOMEM;
	}
	return 0;
}

/* ---------------- /proc/kcore ELF-aware scrubber ---------------- */

struct kcore_seg {
	u64 p_offset;
	u64 p_vaddr;
	u64 p_filesz;
};

struct kcore_priv {
	struct mutex lock;
	bool parsed;
	int seg_count;
	struct kcore_seg segs[AR_MAX_KCORE_PHDRS];
};

static void kcore_dtor(struct antirpe_file_ctx *ctx)
{
	struct kcore_priv *kp = (struct kcore_priv *)ctx->priv;

	if (!kp)
		return;
	mutex_destroy(&kp->lock);
	kfree(kp);
}

static void kcore_parse_phdrs_locked(struct file *file, struct kcore_priv *kp)
{
	struct file *raw;
	Elf64_Ehdr ehdr;
	loff_t pos = 0;
	int i;

	kp->parsed = true;
	raw = wind_dentry_open(&file->f_path, O_RDONLY, current_cred());
	if (IS_ERR(raw))
		return;

	if (wind_kernel_read(raw, &ehdr, sizeof(ehdr), &pos) != sizeof(ehdr))
		goto out;
	if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
	    ehdr.e_ident[EI_CLASS] != ELFCLASS64)
		goto out;

	pos = (loff_t)ehdr.e_phoff;
	for (i = 0; i < ehdr.e_phnum && kp->seg_count < AR_MAX_KCORE_PHDRS; i++) {
		Elf64_Phdr ph;

		if (wind_kernel_read(raw, &ph, sizeof(ph), &pos) != sizeof(ph))
			break;
		if (ph.p_type == PT_LOAD && ph.p_filesz > 0) {
			kp->segs[kp->seg_count].p_offset = ph.p_offset;
			kp->segs[kp->seg_count].p_vaddr = ph.p_vaddr;
			kp->segs[kp->seg_count].p_filesz = ph.p_filesz;
			kp->seg_count++;
		}
	}

out:
	fput(raw);
}

static void kcore_scrub_range(struct file *file, struct kcore_priv *kp,
			      u64 file_off, char __user *ubuf, size_t len)
{
	u8 *kbuf;
	int i;

	mutex_lock(&kp->lock);
	if (!kp->parsed)
		kcore_parse_phdrs_locked(file, kp);
	mutex_unlock(&kp->lock);

	kbuf = kmalloc(min_t(size_t, len, AR_SCRUB_CHUNK), GFP_KERNEL);
	if (!kbuf)
		return;

	for (i = 0; i < kp->seg_count; i++) {
		u64 so = kp->segs[i].p_offset;
		u64 se = so + kp->segs[i].p_filesz;
		u64 ro = file_off;
		u64 re = file_off + len;

		if (ro < se && re > so) {
			u64 ov_s = max(ro, so);
			u64 ov_e = min(re, se);
			u64 done = 0;
			u64 ov_total = ov_e - ov_s;

			while (done < ov_total) {
				size_t step = (size_t)min_t(u64, ov_total - done, AR_SCRUB_CHUNK);
				size_t uoff = (size_t)((ov_s + done) - file_off);
				unsigned long va = (unsigned long)(kp->segs[i].p_vaddr +
								   ((ov_s + done) - so));

				if (copy_from_user(kbuf, ubuf + uoff, step) == 0) {
					antirpe_sc_scrub_kaddr(va, kbuf, step);
					if (copy_to_user(ubuf + uoff, kbuf, step))
						;
				}
				done += step;
			}
		}
	}
	kfree(kbuf);
}

static ssize_t kcore_wrap_read(struct file *file, char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	struct antirpe_file_ctx *ctx;
	struct kcore_priv *kp;
	loff_t start = *ppos;
	ssize_t ret;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;
	kp = (struct kcore_priv *)ctx->priv;

	ret = ctx->orig_fops && ctx->orig_fops->read ?
	      ctx->orig_fops->read(file, ubuf, count, ppos) : -EIO;
	if (ret > 0 && kp && start >= 0)
		kcore_scrub_range(file, kp, (u64)start, ubuf, (size_t)ret);

	antirpe_fops_put(ctx);
	return ret;
}

static ssize_t kcore_wrap_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct antirpe_file_ctx *ctx;
	struct kcore_priv *kp;
	loff_t start = iocb->ki_pos;
	struct iov_iter saved = *to;
	ssize_t ret;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;
	kp = (struct kcore_priv *)ctx->priv;

	ret = ctx->orig_fops && ctx->orig_fops->read_iter ?
	      ctx->orig_fops->read_iter(iocb, to) : -EIO;

	/* For single-iovec / ubuf user reads, scrub in place safely across 5.10~6.18. */
	if (ret > 0 && kp && start >= 0) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
		if (iter_is_ubuf(&saved)) {
			void __user *ubuf = (char __user *)saved.ubuf + saved.iov_offset;

			kcore_scrub_range(file, kp, (u64)start, ubuf, (size_t)ret);
		} else if (user_backed_iter(&saved) && saved.nr_segs == 1) {
			const struct iovec *iv = iter_iov(&saved);

			if (iv)
				kcore_scrub_range(file, kp, (u64)start,
						  (char __user *)iv->iov_base + saved.iov_offset,
						  (size_t)ret);
		}
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
		if (iter_is_ubuf(&saved)) {
			void __user *ubuf = (char __user *)saved.ubuf + saved.iov_offset;

			kcore_scrub_range(file, kp, (u64)start, ubuf, (size_t)ret);
		} else if (iter_is_iovec(&saved) && saved.nr_segs == 1 && saved.iov) {
			kcore_scrub_range(file, kp, (u64)start,
					  (char __user *)saved.iov->iov_base + saved.iov_offset,
					  (size_t)ret);
		}
#else
		if (iter_is_iovec(&saved) && saved.nr_segs == 1 && saved.iov) {
			kcore_scrub_range(file, kp, (u64)start,
					  (char __user *)saved.iov->iov_base + saved.iov_offset,
					  (size_t)ret);
		}
#endif
	}

	antirpe_fops_put(ctx);
	return ret;
}

static const struct file_operations kcore_overrides = {
	.read = kcore_wrap_read,
	.read_iter = kcore_wrap_read_iter,
};

int antirpe_lpe_wrap_kcore(struct file *file)
{
	struct kcore_priv *kp;

	if (!file)
		return -EINVAL;
	kp = kzalloc(sizeof(*kp), GFP_KERNEL);
	if (!kp)
		return -ENOMEM;
	mutex_init(&kp->lock);
	if (!antirpe_fops_wrap(file, AR_FILE_PROC_KCORE, &kcore_overrides,
			       kp, kcore_dtor)) {
		mutex_destroy(&kp->lock);
		kfree(kp);
		return -ENOMEM;
	}
	return 0;
}

/* ---------------- /dev/kmsg redactor ---------------- */

static ssize_t kmsg_wrap_read(struct file *file, char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	struct antirpe_file_ctx *ctx;
	char *kbuf;
	int tries;
	ssize_t ret = -EAGAIN;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;
	if (!ctx->orig_fops || !ctx->orig_fops->read) {
		antirpe_fops_put(ctx);
		return -EIO;
	}

	kbuf = kmalloc(min_t(size_t, count, 8192), GFP_KERNEL);
	if (!kbuf) {
		antirpe_fops_put(ctx);
		return -ENOMEM;
	}

	for (tries = 0; tries < 32; tries++) {
		size_t cap = min_t(size_t, count, 8192);
		char *filtered;
		size_t flen = 0;
		int fstat;

		ret = ctx->orig_fops->read(file, ubuf, cap, ppos);
		if (ret <= 0)
			break;
		if (copy_from_user(kbuf, ubuf, (size_t)ret)) {
			ret = -EFAULT;
			break;
		}
		filtered = kmalloc((size_t)ret + 1, GFP_KERNEL);
		if (!filtered)
			break;
		fstat = antirpe_sc_filter_kmsg_record(kbuf, (size_t)ret,
						      filtered, (size_t)ret, &flen);
		kfree(filtered);
		if (fstat == 0)
			break;
		/* Dropped sensitive record; advance to next kmsg record. */
		ret = -EAGAIN;
	}

	kfree(kbuf);
	antirpe_fops_put(ctx);
	return ret;
}

static const struct file_operations kmsg_overrides = {
	.read = kmsg_wrap_read,
};

int antirpe_lpe_wrap_kmsg(struct file *file)
{
	return antirpe_fops_wrap(file, AR_FILE_DEV_KMSG, &kmsg_overrides,
				 NULL, NULL) ? 0 : 0;
}

/* ---------------- Filtered virtual /proc & tracefs readers ---------------- */

#define DEFINE_VIRT_FILTER_WRAP(name, kind_enum, max_cap, filter_fn)           \
static int fill_##name(struct antirpe_file_ctx *ctx, char **out, size_t *len)  \
{                                                                              \
	char *raw = NULL;                                                      \
	size_t rlen = 0;                                                       \
	int err = read_raw_snapshot(ctx->file, (max_cap), &raw, &rlen);        \
	if (err)                                                               \
		return err;                                                    \
	err = filter_fn(raw, rlen, out, len);                                  \
	vfree(raw);                                                            \
	return err;                                                            \
}                                                                              \
static ssize_t read_##name(struct file *file, char __user *buf,                \
			   size_t count, loff_t *ppos)                         \
{                                                                              \
	return antirpe_fops_virt_read(file, buf, count, ppos, fill_##name);    \
}                                                                              \
static ssize_t read_iter_##name(struct kiocb *iocb, struct iov_iter *to)       \
{                                                                              \
	return antirpe_fops_virt_read_iter(iocb, to, fill_##name);             \
}                                                                              \
static const struct file_operations overrides_##name = {                       \
	.read = read_##name,                                                   \
	.read_iter = read_iter_##name,                                         \
};                                                                             \
int antirpe_lpe_wrap_##name(struct file *file)                                 \
{                                                                              \
	return antirpe_fops_wrap(file, (kind_enum), &overrides_##name,         \
				 NULL, NULL) ? 0 : 0;                          \
}

DEFINE_VIRT_FILTER_WRAP(modules,    AR_FILE_PROC_MODULES,    AR_MAX_PROC_SNAPSHOT,  antirpe_sc_filter_modules)
DEFINE_VIRT_FILTER_WRAP(kallsyms,   AR_FILE_PROC_KALLSYMS,   AR_MAX_KALLSYMS_SNAP,  antirpe_sc_filter_kallsyms)
DEFINE_VIRT_FILTER_WRAP(kprobes,    AR_FILE_KPROBES_LIST,    AR_MAX_PROC_SNAPSHOT,  antirpe_sc_filter_kprobes)
DEFINE_VIRT_FILTER_WRAP(cmdline,    AR_FILE_PROC_CMDLINE,    AR_MAX_PROC_SNAPSHOT,  antirpe_sc_filter_cmdline)
DEFINE_VIRT_FILTER_WRAP(bootconfig, AR_FILE_PROC_BOOTCONFIG, AR_MAX_PROC_SNAPSHOT,  antirpe_sc_filter_bootconfig)
DEFINE_VIRT_FILTER_WRAP(mountinfo,  AR_FILE_PROC_MOUNTINFO,  AR_MAX_PROC_SNAPSHOT,  antirpe_sc_filter_mountinfo)

/* ---------------- init_module / finit_module gating ---------------- */

static asmlinkage long antirpe_sys_init_module(const struct pt_regs *regs)
{
	if (unlikely(!orig_init_module))
		return -ENOSYS;

	if (g_ar_cfg.enable_lpe_guard && !antirpe_is_trusted_system_caller(current)) {
		atomic64_inc(&g_ar_stats.modload_blocked);
		ar_dbg("blocked init_module from tgid=%d\n", current->tgid);
		/* Return -ENOEXEC to mimic stock GKI version/format rejection. */
		return -ENOEXEC;
	}
	return orig_init_module(regs);
}

static asmlinkage long antirpe_sys_finit_module(const struct pt_regs *regs)
{
	if (unlikely(!orig_finit_module))
		return -ENOSYS;

	if (g_ar_cfg.enable_lpe_guard && !antirpe_is_trusted_system_caller(current)) {
		atomic64_inc(&g_ar_stats.modload_blocked);
		ar_dbg("blocked finit_module from tgid=%d\n", current->tgid);
		return -ENOEXEC;
	}
	return orig_finit_module(regs);
}

int antirpe_lpe_init(void)
{
	if (!g_ar_cfg.enable_lpe_guard)
		return 0;

	if (g_ar_cfg.pmicwd_honeypot) {
		struct file *existing = wind_filp_open("/proc/pmicwd", O_RDONLY, 0);

		if (IS_ERR(existing))
			pmicwd_honeypot_pde = proc_create("pmicwd", 0644, NULL,
							  &pmicwd_hp_ops);
		else
			filp_close(existing, NULL);
	}

	antirpe_syscall_hook(__NR_init_module, antirpe_sys_init_module,
			     &orig_init_module);
	antirpe_syscall_hook(__NR_finit_module, antirpe_sys_finit_module,
			     &orig_finit_module);
	return 0;
}

void antirpe_lpe_exit(void)
{
	if (!g_ar_cfg.enable_lpe_guard)
		return;

	antirpe_syscall_unhook(__NR_init_module);
	antirpe_syscall_unhook(__NR_finit_module);

	if (pmicwd_honeypot_pde) {
		proc_remove(pmicwd_honeypot_pde);
		pmicwd_honeypot_pde = NULL;
	}
}
