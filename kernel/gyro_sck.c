#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/kprobes.h>
#include <linux/uio.h>
#include <linux/uaccess.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/version.h>
#include <net/sock.h>

#include "gyro_sck.h"
#include "resolve.h"

/* Android ASensorEvent（内核侧镜像），固定 104 字节 */
struct sensor_event_k {
	s32 version;
	s32 sensor;
	s32 type;
	s32 reserved0;
	s64 timestamp;
	union {
		float data[16];
		u8    data8[16];
	};
	s32 flags;
	s32 reserved1[3];
};

#define SCK_EVENT_SIZE		((int)sizeof(struct sensor_event_k))
#define SCK_MAX_BYTES		8192	/* 一次最多改写多少字节 */
#define SCK_STRIDE		4	/* 4 字节对齐扫描 */

/* _copy_from_iter: (void *to, size_t n, struct iov_iter *from) */
typedef size_t (*copy_from_iter_fn)(void *, size_t, struct iov_iter *);
/* iov_iter_revert: (struct iov_iter *i, size_t bytes) */
typedef void (*iter_revert_fn)(struct iov_iter *, size_t);
/* iov_iter_kvec: (struct iov_iter *, unsigned int, const struct kvec *, unsigned long, size_t) */
typedef void (*iter_kvec_fn)(struct iov_iter *, unsigned int, const struct kvec *,
			     unsigned long, size_t);

static copy_from_iter_fn g_copy_from_iter;
static iter_revert_fn    g_revert;
static iter_kvec_fn      g_kvec;
/* iov_iter_count 在部分内核里不是导出符号，统一走 kallsyms */
typedef size_t (*iter_count_fn)(const struct iov_iter *);
static iter_count_fn     g_iter_count;

static struct wind_gyro_cfg  g_cfg;
static struct wind_gyro_stat g_stat;
static struct kprobe        g_kp;
static int                  g_on;

/*
 * 单线程暂存：pre 里分配，post 里释放。
 * 用 per-cpu 指针即可（sendmsg 不会在中断里递归进入同一核）。
 */
struct sck_hold {
	void  *buf;
	size_t len;
};
static DEFINE_PER_CPU(struct sck_hold, g_hold);

static bool sck_is_target(void)
{
	if (g_cfg.tgid)
		return current->tgid == (pid_t)g_cfg.tgid;
	/* 未指定则按名字认 system_server */
	return strncmp(current->comm, "system_server", TASK_COMM_LEN) == 0;
}

static void sck_rewrite(struct sensor_event_k *e)
{
	float s[3];
	float o[3];
	int i;

	/*
	 * 用乘法代替除法：x/1000.0f 会生成 __divsf3（libgcc 软浮点），
	 * 内核不导出该符号，modpost 会报 undefined。乘 0.001f 是硬件 fmul。
	 * 同时把 multiply-add 拆成两步，避免被合成 fmaf。
	 */
	s[0] = g_cfg.sx * 0.001f;
	s[1] = g_cfg.sy * 0.001f;
	s[2] = g_cfg.sz * 0.001f;
	o[0] = g_cfg.ox * 0.001f;
	o[1] = g_cfg.oy * 0.001f;
	o[2] = g_cfg.oz * 0.001f;

	for (i = 0; i < 3; i++) {
		if (g_cfg.silence)
			e->data[i] = 0.0f;
		else {
			float t = e->data[i] * s[i];

			e->data[i] = t + o[i];
		}
	}
}

static int sck_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct msghdr *msg;
	struct iov_iter *it;
	struct sck_hold *h;
	struct kvec kv;
	void *buf;
	size_t len, done, off;
	int n = 0, changed = 0;

	(void)p;
	if (!g_on || !sck_is_target() || !g_copy_from_iter || !g_kvec || !g_iter_count)
		return 0;

	/* unix_seqpacket_sendmsg(struct socket *sock, struct msghdr *msg, size_t size) */
	msg = (struct msghdr *)regs->regs[1];
	if (!msg)
		return 0;
	it = &msg->msg_iter;
	len = g_iter_count ? g_iter_count(it) : 0;
	if (!len || len > SCK_MAX_BYTES)
		return 0;
	if (len < (size_t)SCK_EVENT_SIZE)
		return 0;

	buf = kmalloc(len, GFP_ATOMIC);
	if (!buf)
		return 0;

	done = g_copy_from_iter(buf, len, it);
	if (done != len) {
		/* 抓取失败：回滚迭代器，放弃本次改写 */
		if (g_revert)
			g_revert(it, done);
		kfree(buf);
		g_stat.last_err = -EFAULT;
		return 0;
	}
	g_revert(it, len);	/* 迭代器回到起点，准备换成 kvec */

	for (off = 0; off + SCK_EVENT_SIZE <= len; off += SCK_STRIDE) {
		struct sensor_event_k *e = (struct sensor_event_k *)((u8 *)buf + off);

		/* 版本与保留位做基本校验，避免误改非传感器流 */
		if (e->version != 1 || e->reserved0 != 0)
			continue;
		n++;
		/* SENSOR_TYPE_GYROSCOPE = 4, _UNCALIBRATED = 16, _LIS3DH = 4 */
		if (e->type != 4 && e->type != 16)
			continue;
		sck_rewrite(e);
		changed++;
	}

	h = this_cpu_ptr(&g_hold);
	kfree(h->buf);
	h->buf = buf;
	h->len = len;

	kv.iov_base = buf;
	kv.iov_len = len;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
	g_kvec(it, ITER_SOURCE, &kv, 1, len);
#else
	g_kvec(it, WRITE, &kv, 1, len);
#endif

	g_stat.calls++;
	g_stat.events += n;
	g_stat.rewritten += changed;
	return 0;
}

static void sck_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct sck_hold *h = this_cpu_ptr(&g_hold);

	(void)p; (void)regs; (void)flags;
	if (h->buf) {
		kfree(h->buf);
		h->buf = NULL;
		h->len = 0;
	}
}

static int sck_resolve(void)
{
	long v;

	if (!g_copy_from_iter) {
		v = wind_resolve_sym("_copy_from_iter");
		if (!v)
			return -ENOENT;
		g_copy_from_iter = (copy_from_iter_fn)v;
	}
	if (!g_revert) {
		v = wind_resolve_sym("iov_iter_revert");
		if (!v)
			return -ENOENT;
		g_revert = (iter_revert_fn)v;
	}
	if (!g_iter_count) {
		v = wind_resolve_sym("iov_iter_count");
		if (v)
			g_iter_count = (iter_count_fn)v;
	}
	if (!g_kvec) {
		v = wind_resolve_sym("iov_iter_kvec");
		if (!v)
			return -ENOENT;
		g_kvec = (iter_kvec_fn)v;
	}
	return 0;
}

int wind_gyro_sck_start(void)
{
	int r;

	if (g_on)
		return 0;
	r = sck_resolve();
	if (r) {
		g_stat.last_err = r;
		return r;
	}

	memset(&g_kp, 0, sizeof(g_kp));
	g_kp.symbol_name = "unix_seqpacket_sendmsg";
	g_kp.pre_handler = sck_pre;
	g_kp.post_handler = sck_post;
	r = register_kprobe(&g_kp);
	if (r) {
		g_stat.last_err = r;
		return r;
	}
	g_on = 1;
	g_stat.on = 1;
	g_stat.last_err = 0;
	return 0;
}

void wind_gyro_sck_stop(void)
{
	if (!g_on)
		return;
	unregister_kprobe(&g_kp);
	g_on = 0;
	g_stat.on = 0;
}

void wind_gyro_sck_set_cfg(const struct wind_gyro_cfg *cfg)
{
	if (!cfg)
		return;
	g_cfg = *cfg;
	g_stat.tgid = cfg->tgid;
}

void wind_gyro_sck_get_stat(struct wind_gyro_stat *st)
{
	if (st)
		*st = g_stat;
}
