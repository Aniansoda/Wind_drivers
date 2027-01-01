// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/hashtable.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/ptrace.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/mm.h>

#include "antirpe.h"
#include "antirpe_fops.h"
#include "antirpe_memguard.h"
#include "antirpe_syscall.h"

#define SHADOW_HASH_BITS   8
#define SHADOW_MAX_PAGES   256
#define SHADOW_CHUNK_SIZE  4096UL
#define SHADOW_MAX_WRITE   (64UL * 1024)

struct shadow_page_entry {
	struct hlist_node node;
	struct list_head lru;
	pid_t caller_tgid;
	pid_t target_tgid;
	unsigned long page_addr;
	u8 data[SHADOW_CHUNK_SIZE];
	u8 mask[SHADOW_CHUNK_SIZE / 8]; /* bit set => byte came from caller's shadow write */
};

static DEFINE_HASHTABLE(shadow_table, SHADOW_HASH_BITS);
static LIST_HEAD(shadow_lru);
static DEFINE_SPINLOCK(shadow_lock);
static unsigned int shadow_count;

static antirpe_syscall_fn_t orig_process_vm_writev;
static antirpe_syscall_fn_t orig_process_vm_readv;
static antirpe_syscall_fn_t orig_ptrace;

static inline unsigned long shadow_key(pid_t caller, pid_t target, unsigned long paddr)
{
	return ((unsigned long)caller << 20) ^ ((unsigned long)target << 8) ^
	       (paddr / SHADOW_CHUNK_SIZE);
}

static struct shadow_page_entry *find_page_locked(pid_t caller, pid_t target,
						  unsigned long page_addr)
{
	struct shadow_page_entry *e;

	hash_for_each_possible(shadow_table, e, node,
			       shadow_key(caller, target, page_addr)) {
		if (e->caller_tgid == caller && e->target_tgid == target &&
		    e->page_addr == page_addr)
			return e;
	}
	return NULL;
}

static struct shadow_page_entry *insert_page_locked(pid_t caller, pid_t target,
						    unsigned long page_addr,
						    struct shadow_page_entry *spare,
						    bool *used_spare)
{
	struct shadow_page_entry *e;

	*used_spare = false;
	e = find_page_locked(caller, target, page_addr);
	if (e) {
		list_move(&e->lru, &shadow_lru);
		return e;
	}

	if (shadow_count >= SHADOW_MAX_PAGES && !list_empty(&shadow_lru)) {
		e = list_last_entry(&shadow_lru, struct shadow_page_entry, lru);
		hash_del(&e->node);
		list_del(&e->lru);
		shadow_count--;
		memset(e, 0, sizeof(*e));
	} else {
		e = spare;
		*used_spare = true;
	}

	if (!e)
		return NULL;
	e->caller_tgid = caller;
	e->target_tgid = target;
	e->page_addr = page_addr;
	hash_add(shadow_table, &e->node, shadow_key(caller, target, page_addr));
	list_add(&e->lru, &shadow_lru);
	shadow_count++;
	return e;
}

ssize_t antirpe_memguard_shadow_write(pid_t caller_tgid, pid_t target_tgid,
				      unsigned long addr, const void *kbuf, size_t len)
{
	const u8 *src = (const u8 *)kbuf;
	size_t done = 0;

	if (!kbuf || !len)
		return 0;

	while (done < len) {
		unsigned long cur = addr + done;
		unsigned long page_addr = cur & ~(SHADOW_CHUNK_SIZE - 1);
		size_t off = (size_t)(cur & (SHADOW_CHUNK_SIZE - 1));
		size_t chunk = min_t(size_t, SHADOW_CHUNK_SIZE - off, len - done);
		struct shadow_page_entry *spare, *e;
		unsigned long flags;
		bool used_spare = false;
		size_t i;

		spare = kzalloc(sizeof(*spare), GFP_KERNEL);
		spin_lock_irqsave(&shadow_lock, flags);
		e = insert_page_locked(caller_tgid, target_tgid, page_addr,
				       spare, &used_spare);
		if (e) {
			memcpy(e->data + off, src + done, chunk);
			for (i = 0; i < chunk; i++) {
				size_t b = off + i;
				e->mask[b >> 3] |= (u8)(1U << (b & 7));
			}
		}
		spin_unlock_irqrestore(&shadow_lock, flags);
		if (!used_spare)
			kfree(spare);
		if (!e)
			break;
		done += chunk;
	}

	atomic64_add(done ? 1 : 0, &g_ar_stats.mem_writes_absorbed);
	return (ssize_t)done;
}

void antirpe_memguard_overlay_read(pid_t caller_tgid, pid_t target_tgid,
				   unsigned long addr, void *kbuf, size_t len)
{
	u8 *dst = (u8 *)kbuf;
	size_t done = 0;
	unsigned long flags;
	bool overlaid = false;

	if (!kbuf || !len)
		return;

	spin_lock_irqsave(&shadow_lock, flags);
	while (done < len) {
		unsigned long cur = addr + done;
		unsigned long page_addr = cur & ~(SHADOW_CHUNK_SIZE - 1);
		size_t off = (size_t)(cur & (SHADOW_CHUNK_SIZE - 1));
		size_t chunk = min_t(size_t, SHADOW_CHUNK_SIZE - off, len - done);
		struct shadow_page_entry *e;

		e = find_page_locked(caller_tgid, target_tgid, page_addr);
		if (e) {
			size_t i;

			for (i = 0; i < chunk; i++) {
				size_t b = off + i;
				if (e->mask[b >> 3] & (u8)(1U << (b & 7))) {
					dst[done + i] = e->data[b];
					overlaid = true;
				}
			}
			list_move(&e->lru, &shadow_lru);
		}
		done += chunk;
	}
	spin_unlock_irqrestore(&shadow_lock, flags);

	if (overlaid)
		atomic64_inc(&g_ar_stats.mem_reads_shadowed);
}

bool antirpe_memguard_has_entries(pid_t caller_tgid, pid_t target_tgid)
{
	struct shadow_page_entry *e;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&shadow_lock, flags);
	list_for_each_entry(e, &shadow_lru, lru) {
		if (e->caller_tgid == caller_tgid && e->target_tgid == target_tgid) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&shadow_lock, flags);
	return found;
}

static bool is_protected_tgid(pid_t tgid)
{
	struct pid *pid;
	struct task_struct *tsk;
	bool prot = false;

	if (tgid <= 0 || tgid == current->tgid)
		return false;

	pid = find_get_pid(tgid);
	if (!pid)
		return false;
	tsk = get_pid_task(pid, PIDTYPE_TGID);
	put_pid(pid);
	if (!tsk)
		return false;

	prot = antirpe_is_protected_gfx_task(tsk);
	put_task_struct(tsk);
	return prot;
}

/* /proc/<pid>/mem wrapped write/read handlers */
static ssize_t proc_mem_shadow_write(struct file *file, const char __user *ubuf,
				     size_t count, loff_t *ppos)
{
	struct antirpe_file_ctx *ctx;
	size_t chunk, done = 0;
	u8 *kbuf;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;

	kbuf = kmalloc(min_t(size_t, count, SHADOW_MAX_WRITE), GFP_KERNEL);
	if (!kbuf) {
		antirpe_fops_put(ctx);
		return -ENOMEM;
	}

	while (done < count) {
		chunk = min_t(size_t, count - done, SHADOW_MAX_WRITE);
		if (copy_from_user(kbuf, ubuf + done, chunk)) {
			kfree(kbuf);
			antirpe_fops_put(ctx);
			return done ? (ssize_t)done : -EFAULT;
		}
		antirpe_memguard_shadow_write(current->tgid, ctx->target_tgid,
					      (unsigned long)(*ppos + done),
					      kbuf, chunk);
		done += chunk;
	}

	*ppos += (loff_t)done;
	kfree(kbuf);
	antirpe_fops_put(ctx);
	return (ssize_t)done;
}

static ssize_t proc_mem_shadow_read(struct file *file, char __user *ubuf,
				    size_t count, loff_t *ppos)
{
	struct antirpe_file_ctx *ctx;
	loff_t orig_pos = *ppos;
	ssize_t ret;

	ctx = antirpe_fops_get(file);
	if (!ctx)
		return -EIO;

	ret = ctx->orig_fops && ctx->orig_fops->read ?
	      ctx->orig_fops->read(file, ubuf, count, ppos) : -EIO;

	if (ret > 0 && antirpe_memguard_has_entries(current->tgid, ctx->target_tgid)) {
		size_t n = min_t(size_t, (size_t)ret, SHADOW_MAX_WRITE);
		u8 *kbuf = kmalloc(n, GFP_KERNEL);

		if (kbuf) {
			if (copy_from_user(kbuf, ubuf, n) == 0) {
				antirpe_memguard_overlay_read(current->tgid,
							      ctx->target_tgid,
							      (unsigned long)orig_pos,
							      kbuf, n);
				if (copy_to_user(ubuf, kbuf, n))
					;
			}
			kfree(kbuf);
		}
	}

	antirpe_fops_put(ctx);
	return ret;
}

static const struct file_operations proc_mem_overrides = {
	.read = proc_mem_shadow_read,
	.write = proc_mem_shadow_write,
};

int antirpe_memguard_wrap_proc_mem(struct file *file, pid_t target_tgid)
{
	struct antirpe_file_ctx *ctx;

	if (!file || !is_protected_tgid(target_tgid) ||
	    antirpe_is_trusted_gfx_peer(current))
		return 0;

	ctx = antirpe_fops_wrap(file, AR_FILE_PROC_MEM, &proc_mem_overrides,
				NULL, NULL);
	if (ctx) {
		ctx->target_tgid = target_tgid;
		ar_dbg("wrapped /proc/%d/mem for caller tgid=%d\n",
		       target_tgid, current->tgid);
	}
	return 0;
}

static ssize_t absorb_iovec_writes(pid_t target_tgid,
				   const struct iovec __user *liov, unsigned long liovcnt,
				   const struct iovec __user *riov, unsigned long riovcnt)
{
	struct iovec lvec, rvec;
	unsigned long li = 0, ri = 0;
	size_t loff = 0, roff = 0;
	ssize_t total = 0;
	u8 *kbuf;

	kbuf = kmalloc(SHADOW_MAX_WRITE, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	while (li < liovcnt && ri < riovcnt) {
		size_t lavail, ravail, step;

		if (copy_from_user(&lvec, &liov[li], sizeof(lvec)) ||
		    copy_from_user(&rvec, &riov[ri], sizeof(rvec))) {
			total = total ? total : -EFAULT;
			break;
		}
		if (loff >= lvec.iov_len) {
			li++;
			loff = 0;
			continue;
		}
		if (roff >= rvec.iov_len) {
			ri++;
			roff = 0;
			continue;
		}
		lavail = lvec.iov_len - loff;
		ravail = rvec.iov_len - roff;
		step = min3(lavail, ravail, (size_t)SHADOW_MAX_WRITE);

		if (copy_from_user(kbuf, (const u8 __user *)lvec.iov_base + loff, step)) {
			total = total ? total : -EFAULT;
			break;
		}
		antirpe_memguard_shadow_write(current->tgid, target_tgid,
					      (unsigned long)rvec.iov_base + roff,
					      kbuf, step);
		loff += step;
		roff += step;
		total += (ssize_t)step;
	}

	kfree(kbuf);
	return total;
}

static void overlay_iovec_reads(pid_t target_tgid,
				const struct iovec __user *liov, unsigned long liovcnt,
				const struct iovec __user *riov, unsigned long riovcnt,
				size_t bytes_read)
{
	struct iovec lvec, rvec;
	unsigned long li = 0, ri = 0;
	size_t loff = 0, roff = 0, remain = bytes_read;
	u8 *kbuf;

	if (!antirpe_memguard_has_entries(current->tgid, target_tgid))
		return;

	kbuf = kmalloc(SHADOW_MAX_WRITE, GFP_KERNEL);
	if (!kbuf)
		return;

	while (remain && li < liovcnt && ri < riovcnt) {
		size_t step;

		if (copy_from_user(&lvec, &liov[li], sizeof(lvec)) ||
		    copy_from_user(&rvec, &riov[ri], sizeof(rvec)))
			break;
		if (loff >= lvec.iov_len) {
			li++;
			loff = 0;
			continue;
		}
		if (roff >= rvec.iov_len) {
			ri++;
			roff = 0;
			continue;
		}
		step = min3(lvec.iov_len - loff, rvec.iov_len - roff,
			    min_t(size_t, remain, SHADOW_MAX_WRITE));
		if (copy_from_user(kbuf, (const u8 __user *)lvec.iov_base + loff, step) == 0) {
			antirpe_memguard_overlay_read(current->tgid, target_tgid,
						      (unsigned long)rvec.iov_base + roff,
						      kbuf, step);
			if (copy_to_user((u8 __user *)lvec.iov_base + loff, kbuf, step))
				;
		}
		loff += step;
		roff += step;
		remain -= step;
	}

	kfree(kbuf);
}

static asmlinkage long antirpe_sys_process_vm_writev(const struct pt_regs *regs)
{
	pid_t pid = (pid_t)regs->regs[0];
	const struct iovec __user *liov = (const struct iovec __user *)regs->regs[1];
	unsigned long lcnt = regs->regs[2];
	const struct iovec __user *riov = (const struct iovec __user *)regs->regs[3];
	unsigned long rcnt = regs->regs[4];

	if (unlikely(!orig_process_vm_writev))
		return -ENOSYS;

	if (g_ar_cfg.enable_mem_guard && is_protected_tgid(pid) &&
	    !antirpe_is_trusted_gfx_peer(current)) {
		return absorb_iovec_writes(pid, liov, lcnt, riov, rcnt);
	}
	return orig_process_vm_writev(regs);
}

static asmlinkage long antirpe_sys_process_vm_readv(const struct pt_regs *regs)
{
	pid_t pid = (pid_t)regs->regs[0];
	const struct iovec __user *liov = (const struct iovec __user *)regs->regs[1];
	unsigned long lcnt = regs->regs[2];
	const struct iovec __user *riov = (const struct iovec __user *)regs->regs[3];
	unsigned long rcnt = regs->regs[4];
	long ret;

	if (unlikely(!orig_process_vm_readv))
		return -ENOSYS;

	ret = orig_process_vm_readv(regs);
	if (ret > 0 && g_ar_cfg.enable_mem_guard && is_protected_tgid(pid) &&
	    !antirpe_is_trusted_gfx_peer(current)) {
		overlay_iovec_reads(pid, liov, lcnt, riov, rcnt, (size_t)ret);
	}
	return ret;
}

static asmlinkage long antirpe_sys_ptrace(const struct pt_regs *regs)
{
	long request = (long)regs->regs[0];
	pid_t pid = (pid_t)regs->regs[1];
	unsigned long addr = regs->regs[2];
	unsigned long data = regs->regs[3];

	if (unlikely(!orig_ptrace))
		return -ENOSYS;

	if (!g_ar_cfg.enable_mem_guard || !is_protected_tgid(pid) ||
	    antirpe_is_trusted_gfx_peer(current))
		return orig_ptrace(regs);

	if (request == PTRACE_POKETEXT || request == PTRACE_POKEDATA) {
		antirpe_memguard_shadow_write(current->tgid, pid, addr,
					      &data, sizeof(data));
		return 0;
	}

	if (request == PTRACE_PEEKTEXT || request == PTRACE_PEEKDATA) {
		long ret = orig_ptrace(regs);

		if (ret == 0 && data && antirpe_memguard_has_entries(current->tgid, pid)) {
			unsigned long word;

			if (copy_from_user(&word, (void __user *)data, sizeof(word)) == 0) {
				antirpe_memguard_overlay_read(current->tgid, pid, addr,
							      &word, sizeof(word));
				if (copy_to_user((void __user *)data, &word, sizeof(word)))
					;
			}
		}
		return ret;
	}

	/*
	 * Prevent arbitrary PC/register hijack (shellcode injection) into
	 * surfaceflinger/composer while preserving non-destructive inspection.
	 */
	if (request == PTRACE_SETREGSET || request == PTRACE_SINGLESTEP)
		return 0;

	return orig_ptrace(regs);
}

int antirpe_memguard_init(void)
{
	if (!g_ar_cfg.enable_mem_guard)
		return 0;

	hash_init(shadow_table);
	antirpe_syscall_hook(__NR_process_vm_writev,
			     antirpe_sys_process_vm_writev, &orig_process_vm_writev);
	antirpe_syscall_hook(__NR_process_vm_readv,
			     antirpe_sys_process_vm_readv, &orig_process_vm_readv);
	antirpe_syscall_hook(__NR_ptrace, antirpe_sys_ptrace, &orig_ptrace);
	return 0;
}

void antirpe_memguard_exit(void)
{
	struct shadow_page_entry *e, *tmp;
	unsigned long flags;

	if (!g_ar_cfg.enable_mem_guard)
		return;

	antirpe_syscall_unhook(__NR_process_vm_writev);
	antirpe_syscall_unhook(__NR_process_vm_readv);
	antirpe_syscall_unhook(__NR_ptrace);
	synchronize_rcu();

	spin_lock_irqsave(&shadow_lock, flags);
	list_for_each_entry_safe(e, tmp, &shadow_lru, lru) {
		hash_del(&e->node);
		list_del(&e->lru);
		kfree(e);
	}
	shadow_count = 0;
	spin_unlock_irqrestore(&shadow_lock, flags);
}
