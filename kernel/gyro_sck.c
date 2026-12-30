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
#define SCK_MAX_BYTES		8192	 
#define SCK_STRIDE		4	 

 
typedef size_t (*copy_from_iter_fn)(void *, size_t, struct iov_iter *);
 
typedef void (*iter_revert_fn)(struct iov_iter *, size_t);
 
typedef void (*iter_kvec_fn)(struct iov_iter *, unsigned int, const struct kvec *,
			     unsigned long, size_t);

static copy_from_iter_fn g_copy_from_iter;
static iter_revert_fn    g_revert;
static iter_kvec_fn      g_kvec;
 
typedef size_t (*iter_count_fn)(const struct iov_iter *);
static iter_count_fn     g_iter_count;

static noinline __attribute__((no_sanitize("cfi"))) size_t sck_call_iter_count(const struct iov_iter *it)
{
	return g_iter_count ? g_iter_count(it) : 0;
}
static noinline __attribute__((no_sanitize("cfi"))) size_t sck_call_copy_from_iter(void *dst, size_t len, struct iov_iter *it)
{
	return g_copy_from_iter ? g_copy_from_iter(dst, len, it) : 0;
}
static noinline __attribute__((no_sanitize("cfi"))) void sck_call_revert(struct iov_iter *it, size_t len)
{
	if (g_revert)
		sck_call_revert(it, len);
}
static noinline __attribute__((no_sanitize("cfi"))) void sck_call_kvec(struct iov_iter *it, unsigned int type,
	const struct kvec *iov, unsigned long nr_segs, size_t len)
{
	if (g_kvec)
		g_kvec(it, type, iov, nr_segs, len);
}

static struct wind_gyro_cfg  g_cfg;
static struct wind_gyro_stat g_stat;
static struct kprobe        g_kp;
static int                  g_on;

 
struct sck_hold {
	void  *buf;
	size_t len;
};
static DEFINE_PER_CPU(struct sck_hold, g_hold);

static bool sck_is_target(void)
{
	if (g_cfg.tgid)
		return current->tgid == (pid_t)g_cfg.tgid;
	 
	return strncmp(current->comm, "system_server", TASK_COMM_LEN) == 0;
}

static void sck_rewrite(struct sensor_event_k *e)
{
	float s[3];
	float o[3];
	int i;

	

 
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

	 
	msg = (struct msghdr *)regs->regs[1];
	if (!msg)
		return 0;
	it = &msg->msg_iter;
	len = sck_call_iter_count(it);
	if (!len || len > SCK_MAX_BYTES)
		return 0;
	if (len < (size_t)SCK_EVENT_SIZE)
		return 0;

	buf = kmalloc(len, GFP_ATOMIC);
	if (!buf)
		return 0;

	done = sck_call_copy_from_iter(buf, len, it);
	if (done != len) {
		 
		sck_call_revert(it, done);
		kfree(buf);
		g_stat.last_err = -EFAULT;
		return 0;
	}
	sck_call_revert(it, len);	 

	for (off = 0; off + SCK_EVENT_SIZE <= len; off += SCK_STRIDE) {
		struct sensor_event_k *e = (struct sensor_event_k *)((u8 *)buf + off);

		 
		if (e->version != 1 || e->reserved0 != 0)
			continue;
		n++;
		 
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
	sck_call_kvec(it, ITER_SOURCE, &kv, 1, len);
#else
	sck_call_kvec(it, WRITE, &kv, 1, len);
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
