#define pr_fmt(fmt) KBUILD_MODNAME ": uxn: " fmt

#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/version.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0))
#include <linux/sched/mm.h>
#endif
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "compat.h"
#include "memory.h"
#include "uxn.h"

struct uxn_page {
	unsigned long va;
	u64 orig_pte;
	__s32 pid;
	u8  active;
	u8  pad[3];
};

static DEFINE_SPINLOCK(g_uxn_lock);
static struct uxn_page g_uxn_pages[UXN_MAX_PAGES];
static bool g_uxn_inited;

static struct uxn_page *uxn_find(unsigned long va_page)
{
	int i;

	for (i = 0; i < UXN_MAX_PAGES; i++)
		if (g_uxn_pages[i].va == va_page && va_page)
			return &g_uxn_pages[i];
	return NULL;
}

/*
 * 按 (va, pid) 找槽：槽位原来是“全局 VA”索引，两个进程命中同一个 VA
 * 会共用同一槽，互相把对方的 PTE 改掉。ARM/DISARM/QUERY 都必须按 pid 区分。
 */
static struct uxn_page *uxn_find_pid(unsigned long va_page, __s32 pid)
{
	int i;

	for (i = 0; i < UXN_MAX_PAGES; i++) {
		struct uxn_page *pg = &g_uxn_pages[i];

		if (pg->va == va_page && va_page && pg->pid == pid)
			return pg;
	}
	return NULL;
}

static struct uxn_page *uxn_free(void)
{
	int i;

	for (i = 0; i < UXN_MAX_PAGES; i++)
		if (!g_uxn_pages[i].va)
			return &g_uxn_pages[i];
	return NULL;
}

static struct mm_struct *uxn_mm_of(__s32 pid)
{
	struct task_struct *task;
	struct mm_struct *mm;

	if (pid <= 0) {
		mm = current->mm;
		if (mm)
			mmget(mm);
		return mm;
	}

	rcu_read_lock();
	task = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return NULL;

	mm = kh_get_task_mm(task);
	put_task_struct(task);
	return mm;
}

int uxn_module_init(void)
{
	spin_lock_bh(&g_uxn_lock);
	memset(g_uxn_pages, 0, sizeof(g_uxn_pages));
	spin_unlock_bh(&g_uxn_lock);
	g_uxn_inited = true;
	return 0;
}

void uxn_module_exit(void)
{
	int i;

	for (i = 0; i < UXN_MAX_PAGES; i++) {
		struct uxn_page pg;
		struct mm_struct *mm;

		spin_lock_bh(&g_uxn_lock);
		pg = g_uxn_pages[i];
		spin_unlock_bh(&g_uxn_lock);
		if (!pg.va || !pg.active || !pg.orig_pte)
			continue;
		/* 槽里的 pid 现在一定是正数；留着这条兜底，避免 0 再落到 current->mm */
		if (pg.pid <= 0)
			continue;

		mm = uxn_mm_of(pg.pid);
		if (!mm)
			continue;
		wind_pte_write_cached(mm, pg.va, UXN_BIT | UXN_MARK, pg.orig_pte);
		mmput(mm);
	}

	spin_lock_bh(&g_uxn_lock);
	memset(g_uxn_pages, 0, sizeof(g_uxn_pages));
	spin_unlock_bh(&g_uxn_lock);
	g_uxn_inited = false;
}

/*
 * 目标进程退出后回收它名下的 UXN 槽位：
 *   - 目标还活着就先把 PTE 还原（把 UXN_BIT/MARK 清回 orig_pte）；
 *   - 目标已经没了就只清槽（mm 已随进程销毁，PTE 无需再动）。
 * 不回收的话：16 个槽只进不出，第 17 次 OP_UXN 恒 -ENOSPC；而且槽里存的是
 * 数字 pid，pid 复用后会把别人的页 PTE 改掉。
 */
int uxn_release_pid(pid_t pid)
{
	int i, n = 0;

	if (pid <= 0)
		return 0;
	for (i = 0; i < UXN_MAX_PAGES; i++) {
		struct uxn_page pg;
		struct mm_struct *mm;

		spin_lock_bh(&g_uxn_lock);
		pg = g_uxn_pages[i];
		if (pg.va && pg.active && (pid_t)pg.pid == pid)
			memset(&g_uxn_pages[i], 0, sizeof(g_uxn_pages[i]));
		else
			pg.va = 0;
		spin_unlock_bh(&g_uxn_lock);
		if (!pg.va)
			continue;
		n++;
		if (!pg.orig_pte)
			continue;
		mm = uxn_mm_of((__s32)pid);
		if (!mm)
			continue;
		wind_pte_write_cached(mm, pg.va, UXN_BIT | UXN_MARK, pg.orig_pte);
		mmput(mm);
	}
	return n;
}

int uxn_page_armed(unsigned long va)
{
	struct uxn_page *pg;

	spin_lock_bh(&g_uxn_lock);
	pg = uxn_find(va & ~0xfffUL);
	spin_unlock_bh(&g_uxn_lock);
	return pg && pg->active;
}

long uxn_control(void __user *arg)
{
	struct uxn_request req;
	struct uxn_page *pg;
	struct mm_struct *mm;
	pid_t opid;
	unsigned long va_page;
	u64 pte = 0;
	int err = 0, ret = 0;

	if (!g_uxn_inited)
		return -ENODEV;
	if (!arg)
		return -EINVAL;
	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	if (!req.addr)
		return -EINVAL;

	va_page = (unsigned long)req.addr & ~0xfffUL;

	/*
	 * req.pid <= 0 表示“调用者自己”。这里立刻归一成具体 tgid 再往下用：
	 * 否则槽里存的是 0，等目标/客户端退出、或在 rmmod 的上下文里回收时，
	 * uxn_mm_of(0) 会取到 current->mm —— 也就是把 PTE 还原到无关进程头上。
	 */
	opid = req.pid > 0 ? (pid_t)req.pid : task_tgid_vnr(current);
	if (opid <= 0)
		return -ESRCH;

	mm = uxn_mm_of((__s32)opid);
	if (!mm)
		return -ESRCH;
	if (!wind_is_user_va(mm, (unsigned long)req.addr)) {
		mmput(mm);
		return -EFAULT;
	}

	switch (req.action) {
	case UXN_ACTION_ARM:
		spin_lock_bh(&g_uxn_lock);
		pg = uxn_find_pid(va_page, (__s32)opid);
		if (!pg) {
			pg = uxn_free();
			if (pg) {
				pg->va = va_page;
				pg->active = 0;
				pg->orig_pte = 0;
			}
		}
		spin_unlock_bh(&g_uxn_lock);
		if (!pg) {
			ret = -ENOSPC;
			break;
		}

		pte = wind_pte_read_cached(mm, va_page, &err);
		if (err || !(pte & 1)) {
			ret = -EFAULT;
			break;
		}
		spin_lock_bh(&g_uxn_lock);
		if (!(pte & UXN_MARK))
			pg->orig_pte = pte & ~UXN_BIT;
		pg->pid = (__s32)opid;
		pg->active = 1;
		spin_unlock_bh(&g_uxn_lock);

		if (!(pte & UXN_BIT)) {
			ret = wind_pte_write_cached(mm, va_page,
						    UXN_BIT | UXN_MARK,
						    pte | UXN_BIT | UXN_MARK);
			if (ret)
				break;
		}
		req.state = 1;
		req.orig_pte = pg->orig_pte;
		break;

	case UXN_ACTION_DISARM:
		spin_lock_bh(&g_uxn_lock);
		pg = uxn_find_pid(va_page, (__s32)opid);
		spin_unlock_bh(&g_uxn_lock);
		if (!pg) {
			ret = -ENOENT;
			break;
		}
		if (pg->active && pg->orig_pte)
			ret = wind_pte_write_cached(mm, va_page,
						    UXN_BIT | UXN_MARK,
						    pg->orig_pte);
		spin_lock_bh(&g_uxn_lock);
		pg->active = 0;
		pg->orig_pte = 0;
		pg->va = 0;
		spin_unlock_bh(&g_uxn_lock);
		req.state = 0;
		break;

	case UXN_ACTION_QUERY:
		spin_lock_bh(&g_uxn_lock);
		pg = uxn_find_pid(va_page, (__s32)opid);
		if (pg) {
			req.state = pg->active ? 1 : 0;
			req.orig_pte = pg->orig_pte;
		} else {
			req.state = 0;
			req.orig_pte = 0;
		}
		spin_unlock_bh(&g_uxn_lock);
		break;

	default:
		ret = -EINVAL;
		break;
	}

	mmput(mm);

	if (ret)
		return ret;
	if (copy_to_user(arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}
