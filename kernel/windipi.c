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
#include <linux/cpumask.h>
#include <asm/ptrace.h>
#include <asm/thread_info.h>
#include <asm/processor.h>

#include "windipi.h"
#include "sym.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
#define WIND_TIMER_DEL_SYNC(t)	timer_delete_sync(t)
#else
#define WIND_TIMER_DEL_SYNC(t)	del_timer_sync(t)
#endif

#define WIND_IPI_DEFAULT_INTERVAL_US	8333
#define WIND_IPI_MAX_CAPACITY		4096
#define WIND_IPI_MIN_INTERVAL_US	100
#define WIND_IPI_MAX_INTERVAL_US	1000000

struct wind_ipi_slot {
	struct wind_ipi_fp_regs fr;
};

struct wind_ipi_ctx {
	struct task_struct *task;
	struct wind_ipi_fp_regs *out;
	const struct wind_ipi_regs *in;
	int op;
	int result;
};

enum {
	WIND_IPI_OP_READ = 0,
	WIND_IPI_OP_WRITE = 1,
};

static struct {
	struct mutex lock;
	struct task_struct *task;
	u32 tid;
	u32 capacity;
	u32 running;
	u32 head;
	u32 count;
	u64 written;
	u32 interval_us;
	bool pending;
	struct wind_ipi_slot *ring;
	struct timer_list timer;
	struct work_struct work;
	spinlock_t stat_lock;
	struct wind_ipi_stats st;
} g_ipi;

static struct task_struct *wind_ipi_get_task(u32 tid)
{
	struct task_struct *t;

	if (!tid)
		return NULL;
	rcu_read_lock();
	t = find_task_by_vpid(tid);
	if (t && !(t->flags & PF_KTHREAD) && t->mm)
		get_task_struct(t);
	else
		t = NULL;
	rcu_read_unlock();
	return t;
}

static void wind_ipi_fill_gp(struct wind_ipi_regs *gp, struct pt_regs *r)
{
	int i;

	memset(gp, 0, sizeof(*gp));
	for (i = 0; i < 31; i++)
		gp->x[i] = r->regs[i];
	gp->sp = r->sp;
	gp->pc = r->pc;
	gp->pstate = r->pstate;
	gp->valid = 1;
	gp->is_user = user_mode(r) ? 1 : 0;
}

static void wind_ipi_fill_fp(struct wind_ipi_fp_regs *out, struct task_struct *t)
{
	struct user_fpsimd_state *fs = &t->thread.uw.fpsimd_state;

	memcpy(out->q, &fs->vregs, sizeof(out->q));
	out->fpsr = fs->fpsr;
	out->fpcr = fs->fpcr;
	out->valid = 1;
	out->fp_source = WIND_IPI_FP_SOURCE_MEMORY;
}

static void wind_ipi_call_fn(void *data)
{
	struct wind_ipi_ctx *c = data;
	struct pt_regs *r = task_pt_regs(current);

	if (current != c->task) {
		c->result = -EINVAL;
		return;
	}
	if (!r || !user_mode(r)) {
		c->result = -EINVAL;
		return;
	}

	if (c->op == WIND_IPI_OP_WRITE) {
		int i;

		for (i = 0; i < 31; i++)
			r->regs[i] = c->in->x[i];
		r->sp = c->in->sp;
		r->pc = c->in->pc;
		r->pstate = (c->in->pstate & ~PSR_MODE_MASK) |
			    (r->pstate & PSR_MODE_MASK);
		c->result = 0;
		return;
	}

	memset(c->out, 0, sizeof(*c->out));
	wind_ipi_fill_gp(&c->out->gp, r);
	wind_ipi_fill_fp(c->out, c->task);
	c->out->timestamp_ns = ktime_get_ns();
	c->result = 0;
}

static int wind_ipi_pick_cpu(struct task_struct *t)
{
	u64 deadline = ktime_get_ns() + 50ULL * NSEC_PER_MSEC;

	for (;;) {
		int cpu1, cpu2;

		if (!READ_ONCE(t->mm) || (READ_ONCE(t->flags) & PF_EXITING))
			return -ESRCH;
		if (READ_ONCE(t->on_cpu)) {
			cpu1 = task_cpu(t);
			cpu2 = task_cpu(t);
			if (cpu1 == cpu2) {
				if (cpu1 == raw_smp_processor_id())
					return -EAGAIN;
				if (cpu1 < nr_cpu_ids && cpu_online(cpu1))
					return cpu1;
			}
		}
		if (ktime_get_ns() >= deadline)
			return -EAGAIN;
		cond_resched();
	}
}

static int wind_ipi_execute_one(struct task_struct *t, int op,
				struct wind_ipi_fp_regs *out,
				const struct wind_ipi_regs *in)
{
	struct wind_ipi_ctx c;
	int cpu, ret;

	if (!t || !t->mm)
		return -ESRCH;

	cpu = wind_ipi_pick_cpu(t);
	if (cpu < 0)
		return cpu;

	c.task = t;
	c.out = out;
	c.in = in;
	c.op = op;
	c.result = -EINVAL;

	ret = smp_call_function_single(cpu, wind_ipi_call_fn, &c, 1);
	if (ret)
		return -EIO;
	return c.result;
}
int wind_ipi_execute_on_task(struct wind_ipi_fp_regs *out)
{
	struct task_struct *t;
	int r;

	if (!out)
		return -EINVAL;
	mutex_lock(&g_ipi.lock);
	t = g_ipi.task;
	if (t)
		get_task_struct(t);
	mutex_unlock(&g_ipi.lock);
	if (!t)
		return -EINVAL;
	r = wind_ipi_execute_one(t, WIND_IPI_OP_READ, out, NULL);
	put_task_struct(t);
	return r;
}

static void wind_ipi_ring_push(const struct wind_ipi_fp_regs *fr)
{
	unsigned long flags;
	u32 idx;

	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	if (g_ipi.ring && g_ipi.capacity) {
		if (g_ipi.count == g_ipi.capacity) {
			g_ipi.st.overwritten++;
		} else {
			g_ipi.count++;
		}
		idx = g_ipi.head;
		g_ipi.ring[idx].fr = *fr;
		g_ipi.head = (idx + 1) % g_ipi.capacity;
		g_ipi.written++;
	}
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
}

static void wind_ipi_timer_fn(struct timer_list *t)
{
	unsigned long flags;
	bool run = false;

	(void)t;
	if (!READ_ONCE(g_ipi.running))
		return;
	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	if (g_ipi.pending) {
		g_ipi.st.coalesced++;
	} else {
		g_ipi.pending = true;
		run = true;
	}
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);

	if (run)
		schedule_work(&g_ipi.work);

	if (READ_ONCE(g_ipi.running))
		mod_timer(&g_ipi.timer,
			  jiffies + usecs_to_jiffies(READ_ONCE(g_ipi.interval_us)));
}

static void wind_ipi_work_fn(struct work_struct *w)
{
	struct wind_ipi_fp_regs fr;
	struct task_struct *t;
	unsigned long flags;
	int r;

	(void)w;
	r = -ESRCH;
	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	g_ipi.st.attempts++;
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
	t = READ_ONCE(g_ipi.task);
	if (t)
		get_task_struct(t);

	if (t) {
		r = wind_ipi_execute_one(t, WIND_IPI_OP_READ, &fr, NULL);
		put_task_struct(t);
	}

	if (r == 0)
		wind_ipi_ring_push(&fr);

	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	if (r == 0) {
		g_ipi.st.valid++;
	} else if (r == -EINVAL) {
		g_ipi.st.invalid++;
	} else if (r == -EAGAIN) {
		g_ipi.st.not_running++;
	} else if (r == -EIO) {
		g_ipi.st.send_errors++;
	} else if (r == -ESRCH) {
		WRITE_ONCE(g_ipi.running, 0);
		g_ipi.st.running = 0;
	}
	g_ipi.pending = false;
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
}

static int wind_ipi_sampler_stop_locked(void)
{
	unsigned long flags;

	WRITE_ONCE(g_ipi.running, 0);
	WIND_TIMER_DEL_SYNC(&g_ipi.timer);
	cancel_work_sync(&g_ipi.work);
	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	g_ipi.pending = false;
	g_ipi.st.running = 0;
	g_ipi.st.tid = 0;
	g_ipi.st.capacity = 0;
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
	return 0;
}

int wind_ipi_session_create(u32 tid, u32 capacity)
{
	struct task_struct *t;
	struct wind_ipi_slot *ring;
	unsigned long flags;

	if (!tid)
		return -EINVAL;
	if (!capacity)
		capacity = 256;
	if (capacity > WIND_IPI_MAX_CAPACITY)
		capacity = WIND_IPI_MAX_CAPACITY;

	t = wind_ipi_get_task(tid);
	if (!t)
		return -ESRCH;

	ring = kcalloc(capacity, sizeof(*ring), GFP_KERNEL);
	if (!ring) {
		put_task_struct(t);
		return -ENOMEM;
	}

	mutex_lock(&g_ipi.lock);
	if (READ_ONCE(g_ipi.running)) {
		mutex_unlock(&g_ipi.lock);
		put_task_struct(t);
		kfree(ring);
		return -EBUSY;
	}
	if (g_ipi.task)
		put_task_struct(g_ipi.task);
	kfree(g_ipi.ring);
	g_ipi.task = t;
	g_ipi.ring = ring;
	g_ipi.tid = tid;
	g_ipi.capacity = capacity;
	g_ipi.head = 0;
	g_ipi.count = 0;
	g_ipi.written = 0;
	g_ipi.pending = false;

	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	memset(&g_ipi.st, 0, sizeof(g_ipi.st));
	g_ipi.st.tid = tid;
	g_ipi.st.capacity = capacity;
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
	mutex_unlock(&g_ipi.lock);
	return 0;
}

int wind_ipi_session_destroy(void)
{
	unsigned long flags;

	mutex_lock(&g_ipi.lock);
	wind_ipi_sampler_stop_locked();
	if (g_ipi.task) {
		put_task_struct(g_ipi.task);
		g_ipi.task = NULL;
	}
	kfree(g_ipi.ring);
	g_ipi.ring = NULL;
	g_ipi.tid = 0;
	g_ipi.capacity = 0;
	g_ipi.head = 0;
	g_ipi.count = 0;
	g_ipi.written = 0;
	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	memset(&g_ipi.st, 0, sizeof(g_ipi.st));
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
	mutex_unlock(&g_ipi.lock);
	return 0;
}

int wind_ipi_sampler_start(u32 interval_us)
{
	unsigned long flags;

	mutex_lock(&g_ipi.lock);
	if (!g_ipi.task || !g_ipi.ring) {
		mutex_unlock(&g_ipi.lock);
		return -EINVAL;
	}
	if (READ_ONCE(g_ipi.running)) {
		wind_ipi_sampler_stop_locked();
	}
	if (!interval_us)
		interval_us = WIND_IPI_DEFAULT_INTERVAL_US;
	if (interval_us < WIND_IPI_MIN_INTERVAL_US)
		interval_us = WIND_IPI_MIN_INTERVAL_US;
	if (interval_us > WIND_IPI_MAX_INTERVAL_US)
		interval_us = WIND_IPI_MAX_INTERVAL_US;
	g_ipi.interval_us = interval_us;

	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	memset(&g_ipi.st, 0, sizeof(g_ipi.st));
	g_ipi.st.tid = g_ipi.tid;
	g_ipi.st.capacity = g_ipi.capacity;
	g_ipi.pending = false;
	g_ipi.st.running = 1;
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);

	WRITE_ONCE(g_ipi.running, 1);
	mod_timer(&g_ipi.timer,
		  jiffies + usecs_to_jiffies(interval_us));
	mutex_unlock(&g_ipi.lock);
	return 0;
}

int wind_ipi_sampler_stop(void)
{
	mutex_lock(&g_ipi.lock);
	wind_ipi_sampler_stop_locked();
	mutex_unlock(&g_ipi.lock);
	return 0;
}

int wind_ipi_stats_get(struct wind_ipi_stats *out)
{
	unsigned long flags;

	if (!out)
		return -EINVAL;
	mutex_lock(&g_ipi.lock);
	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	g_ipi.st.running = READ_ONCE(g_ipi.running) ? 1 : 0;
	g_ipi.st.buffered = g_ipi.count;
	if (g_ipi.st.running) {
		g_ipi.st.tid = g_ipi.tid;
		g_ipi.st.capacity = g_ipi.capacity;
	} else {
		g_ipi.st.tid = 0;
		g_ipi.st.capacity = 0;
	}
	*out = g_ipi.st;
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
	mutex_unlock(&g_ipi.lock);
	return 0;
}

int wind_ipi_read_one(struct wind_ipi_fp_regs *out)
{
	unsigned long flags;
	u32 idx;

	if (!out)
		return -EINVAL;
	mutex_lock(&g_ipi.lock);
	spin_lock_irqsave(&g_ipi.stat_lock, flags);
	if (!g_ipi.count || !g_ipi.ring || !g_ipi.capacity) {
		spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
		mutex_unlock(&g_ipi.lock);
		return -ENODATA;
	}
	idx = (g_ipi.head + g_ipi.capacity - g_ipi.count) % g_ipi.capacity;
	*out = g_ipi.ring[idx].fr;
	g_ipi.count--;
	spin_unlock_irqrestore(&g_ipi.stat_lock, flags);
	mutex_unlock(&g_ipi.lock);
	return 0;
}

int wind_ipi_read_regs(struct wind_ipi_regs *out)
{
	struct wind_ipi_fp_regs fr;
	struct task_struct *t;
	int r;

	if (!out)
		return -EINVAL;
	mutex_lock(&g_ipi.lock);
	t = g_ipi.task;
	if (t)
		get_task_struct(t);
	mutex_unlock(&g_ipi.lock);
	if (!t)
		return -EINVAL;
	r = wind_ipi_execute_one(t, WIND_IPI_OP_READ, &fr, NULL);
	put_task_struct(t);
	if (!r)
		*out = fr.gp;
	return r;
}

int wind_ipi_write_regs(const struct wind_ipi_regs *in)
{
	struct task_struct *t;
	int r;

	if (!in || !in->valid)
		return -EINVAL;
	mutex_lock(&g_ipi.lock);
	t = g_ipi.task;
	if (t)
		get_task_struct(t);
	mutex_unlock(&g_ipi.lock);
	if (!t)
		return -EINVAL;
	r = wind_ipi_execute_one(t, WIND_IPI_OP_WRITE, NULL, in);
	put_task_struct(t);
	return r;
}

int wind_ipi_read_fp(struct wind_ipi_fp_regs *out)
{
	return wind_ipi_execute_on_task(out);
}

int wind_ipi_write_fp(const struct wind_ipi_fp_regs *in)
{
	struct task_struct *t;
	struct user_fpsimd_state *fs;

	if (!in || !in->valid)
		return -EINVAL;
	mutex_lock(&g_ipi.lock);
	t = g_ipi.task;
	if (t)
		get_task_struct(t);
	mutex_unlock(&g_ipi.lock);
	if (!t)
		return -EINVAL;

	fs = &t->thread.uw.fpsimd_state;
	memcpy(&fs->vregs, in->q, sizeof(in->q));
	fs->fpsr = in->fpsr;
	fs->fpcr = in->fpcr;
	set_tsk_thread_flag(t, TIF_FOREIGN_FPSTATE);
	put_task_struct(t);
	return 0;
}

int wind_ipi_init(void)
{
	mutex_init(&g_ipi.lock);
	spin_lock_init(&g_ipi.stat_lock);
	timer_setup(&g_ipi.timer, wind_ipi_timer_fn, 0);
	INIT_WORK(&g_ipi.work, wind_ipi_work_fn);
	return 0;
}

void wind_ipi_exit(void)
{
	wind_ipi_session_destroy();
}
