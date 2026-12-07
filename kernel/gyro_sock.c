#include <linux/kernel.h>
#include <linux/string.h>
extern bool g_wind_unloading;
#include <linux/types.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <asm/ptrace.h>
#include <linux/sched.h>
#include <linux/percpu.h>
#include <linux/uaccess.h>
#include <linux/socket.h>
#include <linux/atomic.h>
#include "gyro.h"
#include "sym.h"
#define ASENSOR_EVENT_SIZE   0x68u
#define ASENSOR_TYPE_OFF     0x08u
#define ASENSOR_DATA_OFF     0x18u
#define SENSOR_TYPE_GYRO         4
#define SENSOR_TYPE_GYRO_UNCAL  16
#define GYRO_MSG_MAX         (2u * 1024u * 1024u)
#define GYRO_IOV_MAX         64
struct gyro_recv_ctx {
	struct iovec __user *iov;
	unsigned long iovlen;
	bool valid;
	void __user *flat_buf;
	unsigned long flat_len;
	bool flat;
};
#define GYRO_KP_MAX 6
#define GYRO_MAXACTIVE 256
static struct kretprobe g_gyro_kps[GYRO_KP_MAX];
static unsigned char g_gyro_kp_kind[GYRO_KP_MAX];
static bool g_gyro_kp_wrapper[GYRO_KP_MAX];
static int g_gyro_kp_cnt;
static bool g_gyro_sock_on;
static bool g_gyro_sock_enabled;
static pid_t g_gyro_tgid;
static atomic64_t g_gyro_msgs = ATOMIC64_INIT(0);
static atomic64_t g_gyro_rewrites = ATOMIC64_INIT(0);
static bool g_gyro_type_dumped;
static unsigned int g_gyro_type_seen;
static unsigned long g_gyro_kp_hits[GYRO_KP_MAX];
static atomic64_t g_gyro_scanned = ATOMIC64_INIT(0);
static unsigned int g_gyro_type_hist[64];
static u32 g_gyro_x_bits;
static u32 g_gyro_y_bits;
#define GYRO_DEADBAND_EXP 6
static u32 gyro_rescale(u32 incoming, u32 target)
{
	int e_in, e_tgt, d;
	u32 mant;
	if ((incoming & 0x7fffffffu) == 0)
		return target;
	e_in  = (incoming >> 23) & 0xff;
	e_tgt = (target   >> 23) & 0xff;
	mant  = (incoming & 0x7fffffu) | 0x800000u;
	if (e_in > e_tgt) {
		d = e_in - e_tgt;
		if (d > 24)
			return incoming;
		mant >>= d;
	} else {
		d = e_tgt - e_in;
		if (d > 24 || d >= GYRO_DEADBAND_EXP)
			return target;
		mant <<= d;
	}
	return (mant & 0x7fffffu) | ((u32)e_tgt << 23) |
	       (incoming & 0x80000000u);
}
/*
 * kretprobe 的处理函数跑在异常上下文里, get_user()/put_user()/copy_from_user()
 * 一旦碰上没驻留的页会缺页 -> 睡 -> "BUG: scheduling while atomic" -> 设备
 * 重启。这里全部换成 nofault 版本: 失败就当这次没读到, 不睡。
 */
static int iov_get_u32(struct iovec *iov, unsigned int n,
		       unsigned long flat_off, u32 *out)
{
	unsigned int i;
	unsigned long acc = 0;
	for (i = 0; i < n; i++) {
		if (flat_off < acc + iov[i].iov_len) {
			unsigned long in = flat_off - acc;
			if (wind_copy_from_user_nofault(out,
					(const void __user *)
					((char __user *)iov[i].iov_base + in), 4))
				return -EFAULT;
			return 0;
		}
		acc += iov[i].iov_len;
	}
	return -EFAULT;
}
static int iov_put_u32(struct iovec *iov, unsigned int n,
		       unsigned long flat_off, u32 val)
{
	unsigned int i;
	unsigned long acc = 0;
	for (i = 0; i < n; i++) {
		if (flat_off < acc + iov[i].iov_len) {
			unsigned long in = flat_off - acc;
			if (wind_copy_to_user_nofault(
					(void __user *)
					((char __user *)iov[i].iov_base + in), &val, 4))
				return -EFAULT;
			return 0;
		}
		acc += iov[i].iov_len;
	}
	return -EFAULT;
}
static void gyro_rewrite_iov(struct iovec *iov, unsigned int n, unsigned long total)
{
	unsigned long off;
	for (off = 0; off + ASENSOR_EVENT_SIZE <= total; off += ASENSOR_EVENT_SIZE) {
		u32 type, raw[2], x, y;
		if (iov_get_u32(iov, n, off + ASENSOR_TYPE_OFF, &type))
			continue;
		atomic64_inc(&g_gyro_scanned);
		if (type < 64)
			g_gyro_type_hist[type]++;
		if (type != SENSOR_TYPE_GYRO && type != SENSOR_TYPE_GYRO_UNCAL) {
			if (!g_gyro_type_dumped &&
			    atomic64_read(&g_gyro_rewrites) == 0 &&
			    g_gyro_type_seen < 8) {
				g_gyro_type_seen++;
				pr_info("[wind] gyro-sock: 事件 type=%u off=%lu (期望 4 或 16)\n",
					type, off);
				if (g_gyro_type_seen >= 8)
					g_gyro_type_dumped = true;
			}
			continue;
		}
		if (iov_get_u32(iov, n, off + ASENSOR_DATA_OFF, &raw[0]))
			continue;
		if (iov_get_u32(iov, n, off + ASENSOR_DATA_OFF + 4, &raw[1]))
			continue;
		x = gyro_rescale(raw[0], READ_ONCE(g_gyro_x_bits));
		y = gyro_rescale(raw[1], READ_ONCE(g_gyro_y_bits));
		if (iov_put_u32(iov, n, off + ASENSOR_DATA_OFF, x))
			continue;
		if (iov_put_u32(iov, n, off + ASENSOR_DATA_OFF + 4, y))
			continue;
		atomic64_inc(&g_gyro_rewrites);
	}
}
/* 解引用之前先确认这个指针像个内核心栈地址: wrapper 入口的 x0 是 pt_regs
 * 指针, 万一探针落到的不是 syscall 入口(或 x0 已被污染), 直接 user_mode()
 * 会读野指针 -> Oops。 */
static bool gyro_kptr_ok(const void *p)
{
	unsigned long v = (unsigned long)p;

	return (v >> 48) == 0xffffUL && !(v & 7);
}
static struct pt_regs *gyro_user_regs(bool wrapper, struct pt_regs *regs)
{
	if (wrapper) {
		struct pt_regs *ur = (struct pt_regs *)regs->regs[0];
		if (!gyro_kptr_ok(ur) || !user_mode(ur))
			return NULL;
		return ur;
	}
	return regs;
}
static int gyro_recv_entry_common(struct kretprobe_instance *ri,
				  struct pt_regs *regs, int idx)
{
	struct gyro_recv_ctx *ctx = (struct gyro_recv_ctx *)ri->data;
	struct user_msghdr umh;
	struct pt_regs *ur;
	bool wrapper = g_gyro_kp_wrapper[idx];
	unsigned char kind = g_gyro_kp_kind[idx];
	if (READ_ONCE(g_wind_unloading))
		return 1;
	memset(ctx, 0, sizeof(*ctx));
	ctx->valid = false;
	if (!READ_ONCE(g_gyro_sock_on))
		return 1;
	if (!READ_ONCE(g_gyro_sock_enabled))
		return 1;
	ur = gyro_user_regs(wrapper, regs);
	if (!ur)
		return 1;
	if (kind) {
		ctx->flat = true;
		ctx->flat_buf = (void __user *)ur->regs[1];
		ctx->flat_len = (unsigned long)ur->regs[2];
		ctx->iov = NULL;
		ctx->iovlen = 0;
		if (!ctx->flat_buf || ctx->flat_len < ASENSOR_EVENT_SIZE)
			return 1;
		if (ctx->flat_len % ASENSOR_EVENT_SIZE)
			return 1;
		g_gyro_kp_hits[idx]++;
		ctx->valid = true;
		return 0;
	}
	ctx->flat = false;
	if (wind_copy_from_user_nofault(&umh, (const void __user *)ur->regs[1],
					sizeof(umh)))
		return 1;
	if (!umh.msg_iov || !umh.msg_iovlen || umh.msg_iovlen > GYRO_IOV_MAX)
		return 1;
	g_gyro_kp_hits[idx]++;
	ctx->iov = umh.msg_iov;
	ctx->iovlen = umh.msg_iovlen;
	ctx->valid = true;
	return 0;
}
#define GYRO_ENTRY_FN(n)						\
static int gyro_recv_entry_##n(struct kretprobe_instance *ri,		\
			       struct pt_regs *regs)			\
{									\
	return gyro_recv_entry_common(ri, regs, (n));			\
}
GYRO_ENTRY_FN(0)
GYRO_ENTRY_FN(1)
GYRO_ENTRY_FN(2)
GYRO_ENTRY_FN(3)
GYRO_ENTRY_FN(4)
GYRO_ENTRY_FN(5)
static int gyro_recv_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct gyro_recv_ctx *ctx = (struct gyro_recv_ctx *)ri->data;
	struct iovec kiov[GYRO_IOV_MAX];
	struct iovec one;
	unsigned long total = 0;
	unsigned int n, i;
	if (!ctx->valid)
		return 0;
	ctx->valid = false;
	if (ctx->flat) {
		long ret = (long)regs_return_value(regs);
		if (ret < (long)ASENSOR_EVENT_SIZE || (unsigned long)ret > ctx->flat_len)
			return 0;
		if ((unsigned long)ret % ASENSOR_EVENT_SIZE)
			return 0;
		one.iov_base = ctx->flat_buf;
		one.iov_len = (unsigned long)ret;
		atomic64_inc(&g_gyro_msgs);
		gyro_rewrite_iov(&one, 1, (unsigned long)ret);
		return 0;
	}
	n = (unsigned int)ctx->iovlen;
	if (!n || n > GYRO_IOV_MAX)
		return 0;
	if (wind_copy_from_user_nofault(kiov, (const void __user *)ctx->iov,
					(size_t)n * sizeof(struct iovec)))
		return 0;
	for (i = 0; i < n; i++)
		total += kiov[i].iov_len;
	if (total < ASENSOR_EVENT_SIZE || total % ASENSOR_EVENT_SIZE)
		return 0;
	atomic64_inc(&g_gyro_msgs);
	gyro_rewrite_iov(kiov, n, total);
	return 0;
}
void gyro_sock_dump(void)
{
	int i, printed = 0;
	pr_info("[wind] gyro-dump: scan=%lld msgs=%lld rewrites=%lld\n",
		(long long)atomic64_read(&g_gyro_scanned),
		(long long)atomic64_read(&g_gyro_msgs),
		(long long)atomic64_read(&g_gyro_rewrites));
	for (i = 0; i < g_gyro_kp_cnt; i++)
		pr_info("[wind] gyro-dump: kp%d %s hits=%lu\n", i,
			g_gyro_kps[i].kp.symbol_name, g_gyro_kp_hits[i]);
	for (i = 0; i < 64 && printed < 8; i++) {
		if (!g_gyro_type_hist[i])
			continue;
		pr_info("[wind] gyro-dump: type=%d count=%u\n", i,
			g_gyro_type_hist[i]);
		printed++;
	}
}
static const struct {
	const char *sym;
	bool wrapper;
	unsigned char kind;
} g_gyro_cands[] = {
	{ "__arm64_sys_recvmsg",  true,  0 },
	{ "__arm64_sys_recvfrom", true,  1 },
	{ "__arm64_sys_read",     true,  1 },
	{ "__sys_recvmsg",        false, 0 },
	{ "ksys_recvmsg",         false, 0 },
};
static void gyro_sock_reset_stats(void)
{
	int i;
	atomic64_set(&g_gyro_msgs, 0);
	atomic64_set(&g_gyro_rewrites, 0);
	atomic64_set(&g_gyro_scanned, 0);
	for (i = 0; i < GYRO_KP_MAX; i++)
		g_gyro_kp_hits[i] = 0;
	for (i = 0; i < 64; i++)
		g_gyro_type_hist[i] = 0;
}
int gyro_sock_install(pid_t system_server_tgid)
{
	unsigned int i;
	int ok = 0;
	static kretprobe_handler_t entry_fns[GYRO_KP_MAX] = {
		gyro_recv_entry_0, gyro_recv_entry_1, gyro_recv_entry_2,
		gyro_recv_entry_3, gyro_recv_entry_4, gyro_recv_entry_5,
	};
	gyro_sock_reset_stats();
	if (g_gyro_kp_cnt > 0) {
		WRITE_ONCE(g_gyro_tgid, system_server_tgid);
		WRITE_ONCE(g_gyro_sock_on, true);
		return 0;
	}
	for (i = 0; i < sizeof(g_gyro_cands) / sizeof(g_gyro_cands[0]); i++) {
		struct kretprobe *kp;
		if (g_gyro_kp_cnt >= GYRO_KP_MAX)
			break;
		kp = &g_gyro_kps[g_gyro_kp_cnt];
		memset(kp, 0, sizeof(*kp));
		kp->kp.symbol_name = g_gyro_cands[i].sym;
		kp->entry_handler = entry_fns[g_gyro_kp_cnt];
		kp->handler = gyro_recv_ret;
		kp->data_size = sizeof(struct gyro_recv_ctx);
		kp->maxactive = GYRO_MAXACTIVE;
		if (register_kretprobe(kp) == 0) {
			g_gyro_kp_kind[g_gyro_kp_cnt] = g_gyro_cands[i].kind;
			g_gyro_kp_wrapper[g_gyro_kp_cnt] = g_gyro_cands[i].wrapper;
			g_gyro_kp_cnt++;
			ok++;
			pr_info("[wind] gyro-sock: 已挂 %s (wrapper=%d kind=%u kretprobe)\n",
				g_gyro_cands[i].sym, (int)g_gyro_cands[i].wrapper,
				(unsigned)g_gyro_cands[i].kind);
		} else {
			pr_info("[wind] gyro-sock: %s 挂不上\n",
				g_gyro_cands[i].sym);
			memset(kp, 0, sizeof(*kp));
		}
	}
	if (!ok) {
		pr_err("[wind] gyro-sock: 所有接收路径符号都挂不上\n");
		return -EOPNOTSUPP;
	}
	WRITE_ONCE(g_gyro_tgid, system_server_tgid);
	WRITE_ONCE(g_gyro_sock_on, true);
	pr_info("[wind] gyro-sock: 共挂 %d 个入口 (kretprobe), tgid=%d\n", ok,
		(int)system_server_tgid);
	return 0;
}
void gyro_sock_remove(void)
{
	int i;
	WRITE_ONCE(g_gyro_sock_on, false);
	WRITE_ONCE(g_gyro_sock_enabled, false);
	for (i = 0; i < g_gyro_kp_cnt; i++) {
		unregister_kretprobe(&g_gyro_kps[i]);
		memset(&g_gyro_kps[i], 0, sizeof(g_gyro_kps[i]));
	}
	g_gyro_kp_cnt = 0;
	pr_info("[wind] gyro-sock: 已卸载, msgs=%lld rewrites=%lld\n",
		(long long)atomic64_read(&g_gyro_msgs),
		(long long)atomic64_read(&g_gyro_rewrites));
}
void gyro_sock_set(u32 x_bits, u32 y_bits)
{
	WRITE_ONCE(g_gyro_x_bits, x_bits);
	WRITE_ONCE(g_gyro_y_bits, y_bits);
}
void gyro_sock_set_enabled(bool enabled)
{
	WRITE_ONCE(g_gyro_sock_enabled, enabled);
}
void gyro_sock_stats(long long *msgs, long long *rewrites)
{
	*msgs = atomic64_read(&g_gyro_msgs);
	*rewrites = atomic64_read(&g_gyro_rewrites);
}
bool gyro_sock_active(void)
{
	return READ_ONCE(g_gyro_sock_on) && g_gyro_kp_cnt > 0;
}
