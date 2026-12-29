#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/version.h>

#include "ghost.h"
#include "memory.h"
#include "resolve.h"

/*
 * 影子区以"预留虚拟地址 + 逐页映射可写页"的方式实现：
 *   1. 在目标进程里找一段空闲地址（优先请求 near 附近）
 *   2. 用我们的映射函数把每页落到新分配的物理页上
 *   3. 写入内容后，上层可以在原址打跳转（配合 inlinehook 使用）
 *
 * 这里不复制参考实现的全部私有结构（它和 ptebp 共用 page 记账），
 * 只保留对外语义：reserve / write / info / destroy。
 */

struct wind_ghost_ent {
	int   used;
	int   tgid;
	u64   base;
	u64   size;
	u64   written;
	struct mm_struct *mm;
	struct task_struct *task;
};

#define WIND_GHOST_MAX 4
static struct wind_ghost_ent g_ghost[WIND_GHOST_MAX];
static DEFINE_MUTEX(g_ghost_lock);

static struct wind_ghost_ent *ghost_find(pid_t tgid)
{
	int i;

	for (i = 0; i < WIND_GHOST_MAX; i++) {
		if (g_ghost[i].used && g_ghost[i].tgid == tgid)
			return &g_ghost[i];
	}
	return NULL;
}

int wind_ghost_reserve(pid_t tgid, u64 size, u64 near, u64 *base_out)
{
	struct wind_ghost_ent *e = NULL;
	struct task_struct *task = NULL;
	struct mm_struct *mm;
	unsigned long base;
	int i, r;

	if (!size || size > (16UL << 20))
		return -EINVAL;

	mm = wind_get_mm_by_tgid(tgid, &task);
	if (!mm)
		return -ESRCH;

	mutex_lock(&g_ghost_lock);
	if (ghost_find(tgid)) {
		mutex_unlock(&g_ghost_lock);
		mmput(mm);
		wind_put_task(task);
		return -EBUSY;
	}
	for (i = 0; i < WIND_GHOST_MAX; i++) {
		if (!g_ghost[i].used) {
			e = &g_ghost[i];
			break;
		}
	}
	if (!e) {
		mutex_unlock(&g_ghost_lock);
		mmput(mm);
		wind_put_task(task);
		return -ENOSPC;
	}

	base = wind_map_exec_page_in(mm, near ? (unsigned long)near : 0);
	if (!base) {
		mutex_unlock(&g_ghost_lock);
		mmput(mm);
		wind_put_task(task);
		return -ENOMEM;
	}

	e->used = 1;
	e->tgid = tgid;
	e->base = base;
	e->size = size;
	e->written = 0;
	e->mm = mm;
	e->task = task;
	r = 0;
	mutex_unlock(&g_ghost_lock);

	if (base_out)
		*base_out = base;
	pr_info("wind-ghost: tgid=%d 预留 %llu 字节 @0x%lx\n", tgid, size, base);
	return r;
}

int wind_ghost_write(u64 base, const void *data, size_t size)
{
	int i;

	if (!data || !size)
		return -EINVAL;

	mutex_lock(&g_ghost_lock);
	for (i = 0; i < WIND_GHOST_MAX; i++) {
		struct wind_ghost_ent *e = &g_ghost[i];

		if (!e->used)
			continue;
		if (base < e->base || base + size > e->base + e->size)
			continue;
		if (!wind_write_process_va(e->mm, (uintptr_t)base, data, size)) {
			mutex_unlock(&g_ghost_lock);
			return -EFAULT;
		}
		e->written += size;
		mutex_unlock(&g_ghost_lock);
		return 0;
	}
	mutex_unlock(&g_ghost_lock);
	return -ENOENT;
}

int wind_ghost_info(pid_t tgid, struct wind_ghost_info *out)
{
	struct wind_ghost_ent *e;
	int r = -ENOENT;

	if (!out)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	mutex_lock(&g_ghost_lock);
	e = ghost_find(tgid);
	if (e) {
		out->active = 1;
		out->tgid = e->tgid;
		out->base = e->base;
		out->size = e->size;
		out->written = e->written;
		out->status = 0;
		r = 0;
	}
	mutex_unlock(&g_ghost_lock);
	return r;
}

int wind_ghost_destroy(pid_t tgid)
{
	struct wind_ghost_ent *e;
	int r = -ENOENT;

	mutex_lock(&g_ghost_lock);
	e = ghost_find(tgid);
	if (e) {
		if (e->mm)
			wind_unmap_in(e->mm, (unsigned long)e->base, e->size);
		if (e->mm)
			mmput(e->mm);
		wind_put_task(e->task);
		memset(e, 0, sizeof(*e));
		r = 0;
	}
	mutex_unlock(&g_ghost_lock);
	return r;
}

/*
 * 卸载/目标退出时清掉全部 ghost 区：
 * 每个槽都持有 mmget + get_task_struct + 目标进程里那块 PFN 映射 VMA，
 * 不回收就会一直挂在内存里（而且目标进程已经死了，VMA 也没人撤）。
 */
int wind_ghost_exit_all(void)
{
	int i, n = 0;

	for (i = 0; i < WIND_GHOST_MAX; i++) {
		if (g_ghost[i].used) {
			if (wind_ghost_destroy((pid_t)g_ghost[i].tgid) == 0)
				n++;
		}
	}
	return n;
}
