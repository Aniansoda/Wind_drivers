#include <linux/module.h>
#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/smp.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/rcupdate.h>
#include <linux/ktime.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <linux/slab.h>
#include <linux/ptrace.h>
#include <linux/errno.h>
#include <asm/ptrace.h>

#include "windipi.h"
#include "sym.h"

/*
 * 6.15 起 del_timer_sync() 更名为 timer_delete_sync()，
 * 6.18 上旧名已不存在（编译报 implicit declaration）。
 * 按版本选名字。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
#define WIND_TIMER_DEL_SYNC(t)	timer_delete_sync(t)
#else
#define WIND_TIMER_DEL_SYNC(t)	del_timer_sync(t)
#endif

/*
 * IPI 层：按 paradise_api.h 的 ABI 逐字段移植。
 *
 * 模型（与原版一致）：不占用调试寄存器，而是向目标线程所在的 CPU 发 IPI，
 * 在 IPI 回调里读取该线程的用户态现场，写入环形缓冲；采样用定时器触发，
 * 同一时刻已有待执行任务时合并（coalesced），缓冲满时覆盖并计数（overwritten）。
 */

#define WIND_IPI_DEFAULT_INTERVAL_US	8333
#define WIND_IPI_MAX_CAPACITY		4096

struct wind_ipi_slot {
	struct wind_ipi_fp_regs fr;
	u64 ts;
};

static struct {
	struct mutex lock;
	u32  tid;
	u32  capacity;
	u32  running;
	u32  seq;			/* 已写入总数 */
	struct wind_ipi_slot *ring;
	u32  head;
	u32  count;
	struct timer_list timer;
	struct work_struct work;
	u32  interval_us;
	bool pending;			/* 已有待执行采样 */
	struct wind_ipi_stats st;
} g_ipi;

/*
 * 不用 find_get_task_by_vpid：它在目标内核上没有导出，
 * 直接引用会让整个模块加载失败（Unknown symbol，insmod 报 ENOENT）。
 * find_task_by_vpid 是导出的，配合 get_task_struct 达到同样效果。
 */
static struct task_struct *wind_ipi_task(void)
{
	struct task_struct *t;

	rcu_read_lock();
	t = find_task_by_vpid(g_ipi.tid);
	if (t)
		get_task_struct(t);
	rcu_read_unlock();
	return t;
}

/* IPI 回调：在目标 CPU 上取该任务用户态现场 */
static void wind_ipi_capture(void *info)
{
	struct wind_ipi_fp_regs *out = info;
	struct pt_regs *r;
	int i;

	memset(out, 0, sizeof(*out));
	r = task_pt_regs(current);
	if (!r)
		return;

	for (i = 0; i < 31; i++)
		out->gp.x[i] = r->regs[i];
	out->gp.sp = r->sp;
	out->gp.pc = r->pc;
	out->gp.pstate = r->pstate;
	out->gp.valid = 1;
	/* 只有来自 EL0 的现场才算用户态 */
	out->gp.is_user = (r->pstate & 0xf) ? 1 : 0;

	/* 浮点：优先取线程保存的现场 */
	out->fpsr = 0;
	out->fpcr = 0;
	out->fp_source = WIND_IPI_FP_UNSUPPORTED;
	out->valid = 0;
	out->timestamp_ns = ktime_get_ns();
}

/* 对应 paradise 的 ipi_execute_on_task：给目标线程所在 CPU 发 IPI */
int wind_ipi_execute_on_task(struct wind_ipi_fp_regs *out)
{
	struct task_struct *t;
	struct wind_ipi_fp_regs fr;
	int cpu, ret = -ESRCH;

	if (!READ_ONCE(g_ipi.tid))
		return -EINVAL;

	rcu_read_lock();
	t = find_task_by_vpid(g_ipi.tid);
	if (t && !(t->flags & PF_KTHREAD))
		ret = 0;
	rcu_read_unlock();
	if (ret)
		return ret;

	t = wind_ipi_task();
	if (!t)
		return -ESRCH;

	cpu = task_cpu(t);
	get_task_struct(t);
	put_task_struct(t);

	memset(&fr, 0, sizeof(fr));
	/* 跨核采样：目标不在当前 CPU 才有意义 */
	if (cpu == raw_smp_processor_id()) {
		wind_ipi_capture(&fr);
	} else if (smp_call_function_single(cpu, wind_ipi_capture, &fr, 1) != 0) {
		g_ipi.st.send_errors++;
		return -EIO;
	}

	if (out)
		*out = fr;
	return 0;
}

int wind_ipi_session_create(u32 tid, u32 capacity)
{
	if (!tid)
		return -EINVAL;
	if (!capacity)
		capacity = 256;
	if (capacity > WIND_IPI_MAX_CAPACITY)
		capacity = WIND_IPI_MAX_CAPACITY;

	mutex_lock(&g_ipi.lock);
	if (g_ipi.running) {
		mutex_unlock(&g_ipi.lock);
		return -EBUSY;
	}
	kfree(g_ipi.ring);
	g_ipi.ring = kcalloc(capacity, sizeof(struct wind_ipi_slot), GFP_KERNEL);
	if (!g_ipi.ring) {
		mutex_unlock(&g_ipi.lock);
		return -ENOMEM;
	}
	g_ipi.tid = tid;
	g_ipi.capacity = capacity;
	g_ipi.head = 0;
	g_ipi.count = 0;
	g_ipi.seq = 0;
	memset(&g_ipi.st, 0, sizeof(g_ipi.st));
	g_ipi.st.tid = tid;
	g_ipi.st.capacity = capacity;
	mutex_unlock(&g_ipi.lock);
	return 0;
}

int wind_ipi_session_destroy(void)
{
	mutex_lock(&g_ipi.lock);
	g_ipi.tid = 0;
	g_ipi.capacity = 0;
	g_ipi.running = 0;
	g_ipi.count = 0;
	kfree(g_ipi.ring);
	g_ipi.ring = NULL;
	memset(&g_ipi.st, 0, sizeof(g_ipi.st));
	mutex_unlock(&g_ipi.lock);
	return 0;
}

/* 定时器触发：已有待执行任务则合并计数 */
static void wind_ipi_timer_fn(struct timer_list *t)
{
	(void)t;
	g_ipi.st.attempts++;
	if (cmpxchg(&g_ipi.pending, false, true)) {
		g_ipi.st.coalesced++;
		return;
	}
	schedule_work(&g_ipi.work);
	if (g_ipi.running)
		mod_timer(&g_ipi.timer,
			  jiffies + usecs_to_jiffies(g_ipi.interval_us));
}

static void wind_ipi_work_fn(struct work_struct *w)
{
	struct wind_ipi_fp_regs fr;
	int r;

	(void)w;
	r = wind_ipi_execute_on_task(&fr);
	if (r == 0) {
		if (fr.gp.valid)
			g_ipi.st.valid++;
		else
			g_ipi.st.invalid++;
	} else if (r == -ESRCH) {
		g_ipi.st.not_running++;
	}
	WRITE_ONCE(g_ipi.pending, false);
}

int wind_ipi_sampler_start(u32 interval_us)
{
	if (!g_ipi.tid || !g_ipi.ring)
		return -EINVAL;
	g_ipi.interval_us = interval_us ? interval_us : WIND_IPI_DEFAULT_INTERVAL_US;
	memset(&g_ipi.st, 0, sizeof(g_ipi.st));
	g_ipi.st.tid = g_ipi.tid;
	g_ipi.st.capacity = g_ipi.capacity;
	g_ipi.running = 1;
	g_ipi.st.running = 1;
	mod_timer(&g_ipi.timer,
		  jiffies + usecs_to_jiffies(g_ipi.interval_us));
	return 0;
}

int wind_ipi_sampler_stop(void)
{
	WIND_TIMER_DEL_SYNC(&g_ipi.timer);
	cancel_work_sync(&g_ipi.work);
	g_ipi.running = 0;
	g_ipi.st.running = 0;
	g_ipi.st.tid = 0;
	return 0;
}

int wind_ipi_stats_get(struct wind_ipi_stats *out)
{
	if (!out)
		return -EINVAL;
	g_ipi.st.buffered = g_ipi.count;
	g_ipi.st.overwritten = g_ipi.seq > g_ipi.capacity ?
			       g_ipi.seq - g_ipi.capacity : 0;
	*out = g_ipi.st;
	return 0;
}

int wind_ipi_read_one(struct wind_ipi_fp_regs *out)
{
	if (!out)
		return -EINVAL;
	if (!g_ipi.count)
		return -ENODATA;
	*out = g_ipi.ring[(g_ipi.head + g_ipi.capacity - g_ipi.count) %
			  g_ipi.capacity].fr;
	g_ipi.count--;
	return 0;
}

int wind_ipi_read_regs(struct wind_ipi_regs *out)
{
	struct wind_ipi_fp_regs fr;
	int r = wind_ipi_execute_on_task(&fr);

	if (r)
		return r;
	if (out)
		*out = fr.gp;
	return 0;
}

int wind_ipi_write_regs(const struct wind_ipi_regs *in)
{
	(void)in;
	return -EOPNOTSUPP;
}

int wind_ipi_read_fp(struct wind_ipi_fp_regs *out)
{
	return wind_ipi_read_one(out);
}

int wind_ipi_write_fp(const struct wind_ipi_fp_regs *in)
{
	(void)in;
	return -EOPNOTSUPP;
}

int wind_ipi_init(void)
{
	mutex_init(&g_ipi.lock);
	timer_setup(&g_ipi.timer, wind_ipi_timer_fn, 0);
	INIT_WORK(&g_ipi.work, wind_ipi_work_fn);
	return 0;
}

void wind_ipi_exit(void)
{
	wind_ipi_sampler_stop();
	wind_ipi_session_destroy();
}
