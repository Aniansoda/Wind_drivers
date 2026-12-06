// SPDX-License-Identifier: GPL-2.0


#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/sched.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/version.h>
#include <linux/syscalls.h>

#include "comm.h"
#include "paras.h"
#include "nlcomm.h"   /* wind_dispatch_ioctl */

extern bool g_wind_unloading;

/* ---------------- 载荷格式 ---------------- */
struct paras_hdr {
	u8  m[4];
	u32 seq;
	u32 op;
	u64 arg;
	u32 sum;
} __packed;

#define PARAS_HDR_LEN 24

/* 魔数四字节分散在四个宏里, 每个都带一次无副作用的位运算, 避免被
 * strings/扫描器一把提出来。改这里等于换协议版本。 */
#define PM0  ((u8)((0x57u ^ 0x00u) & 0xFFu))
#define PM1  ((u8)((0x44u ^ 0x01u) & 0xFEu) | 1u)
#define PM2  ((u8)(0x4Eu + 0x00u))
#define PM3  ((u8)((0x53u << 0) & 0xFFu))

static inline bool paras_magic_ok(const struct paras_hdr *h)
{
	return h->m[0] == PM0 && h->m[1] == PM1 &&
	       h->m[2] == PM2 && h->m[3] == PM3;
}

static inline u32 paras_sum(const struct paras_hdr *h)
{
	return (u32)h->seq * 0x9E3779B1u ^ (u32)h->op ^
	       (u32)(h->arg >> 32) ^ (u32)h->arg;
}

/* ---------------- 每任务结果槽 (zygote 模式: writev 请求 / readv 取结果) --- */
struct paras_slot {
	struct task_struct *task;
	long result;
	u32  seq;
	u64  stamp;
};
#define PARAS_SLOTS 32
static struct paras_slot g_paras_slots[PARAS_SLOTS];
static DEFINE_SPINLOCK(g_paras_lock);

static void paras_store_result(u32 seq, long result)
{
	unsigned long flags;
	int i, victim = 0;

	spin_lock_irqsave(&g_paras_lock, flags);
	for (i = 0; i < PARAS_SLOTS; i++) {
		if (g_paras_slots[i].task == current) {
			g_paras_slots[i].result = result;
			g_paras_slots[i].seq = seq;
			g_paras_slots[i].stamp = jiffies;
			goto out;
		}
		if (g_paras_slots[i].stamp < g_paras_slots[victim].stamp)
			victim = i;
	}
	g_paras_slots[victim].task = current;
	g_paras_slots[victim].result = result;
	g_paras_slots[victim].seq = seq;
	g_paras_slots[victim].stamp = jiffies;
out:
	spin_unlock_irqrestore(&g_paras_lock, flags);
}

static bool paras_take_result(u32 *seq, long *result)
{
	unsigned long flags;
	bool ok = false;
	int i;

	spin_lock_irqsave(&g_paras_lock, flags);
	for (i = 0; i < PARAS_SLOTS; i++) {
		if (g_paras_slots[i].task == current) {
			*seq = g_paras_slots[i].seq;
			*result = g_paras_slots[i].result;
			g_paras_slots[i].task = NULL;
			ok = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_paras_lock, flags);
	return ok;
}

void paras_forget_task(struct task_struct *t)
{
	unsigned long flags;
	int i;

	if (!t)
		return;
	spin_lock_irqsave(&g_paras_lock, flags);
	for (i = 0; i < PARAS_SLOTS; i++)
		if (g_paras_slots[i].task == t)
			g_paras_slots[i].task = NULL;
	spin_unlock_irqrestore(&g_paras_lock, flags);
}

/* ---------------- 防递归 ---------------- */
struct paras_cpu {
	int depth;
	u64 hits;
	u64 reqs;
	u64 bad;
	u64 noctx;	/* 预留: 曾用于 preemptible 检查, 已移除 */
};
/*
 * 不用模块 per-cpu: 模块的 .data..percpu 段要在装载时单独分配, Android GKI
 * 上这一步经常直接失败 —— dmesg 里就是
 *   wind: Could not allocate 36 bytes percpu data
 * 整个驱动装不上 (insmod: Out of memory)。
 * 改成 NR_CPUS 大小的普通数组 + 原始 CPU 号索引, 语义一样, 不占 per-cpu 段。
 */
static struct paras_cpu paras_cpu_state[NR_CPUS];
#define paras_slot() (&paras_cpu_state[raw_smp_processor_id()])

static char g_paras_host[24] = "off";
static int  g_paras_host_id;
static u64  g_paras_reqs, g_paras_bad;

static int paras_nreg(void);

int paras_host_id(void) { return g_paras_host_id; }
const char *paras_host_name(void) { return g_paras_host; }
int paras_hooks(void) { return paras_nreg(); }
void paras_stats(u64 *reqs, u64 *bad)
{
	if (reqs) *reqs = g_paras_reqs;
	if (bad)  *bad = g_paras_bad;
}

/* ---------------- 核心: 识别并处理 ---------------- */
static noinline int paras_try(void __user *buf, unsigned long len)
{
	struct paras_cpu *c = paras_slot();
	struct paras_hdr h;
	long ret;

	if (!buf || len < PARAS_HDR_LEN)
		return 0;
	if (READ_ONCE(g_wind_unloading))
		return 0;

	/* 递归保护: dispatch 里会再次走 syscall, 直接放行 */
	if (c->depth)
		return 0;

	

	if (copy_from_user(&h, buf, sizeof(h)))
		return 0;
	if (!paras_magic_ok(&h)) {
		c->bad++;
		return 0;
	}
	if (h.sum != paras_sum(&h)) {
		c->bad++;
		g_paras_bad++;
		return 0;
	}

	c->depth++;
	c->hits++;
	c->reqs++;
	g_paras_reqs++;

	ret = wind_dispatch_ioctl(h.op, (unsigned long)h.arg);

	paras_store_result(h.seq, ret);

	/* 回写 result: 复用 seq 字段, 客户端按 seq 匹配应答 */
	{
		struct paras_hdr r = h;

		r.seq = h.seq;
		r.arg = (u64)ret;
		r.sum = paras_sum(&r);
		copy_to_user(buf, &r, sizeof(r));
	}

	c->depth--;
	return 1;
}

/* ---------------- zygote: process_vm_readv/writev ---------------- */
static struct pt_regs *paras_uregs(struct pt_regs *regs)
{
	struct pt_regs *ur = (struct pt_regs *)regs->regs[0];

	if (!ur || !user_mode(ur))
		return NULL;
	return ur;
}

static int paras_rdv_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = paras_uregs(regs);
	u64 *save = (u64 *)ri->data;

	if (!ur)
		return 0;
	/* x1 = local_iov, x2 = liovcnt */
	save[0] = ur->regs[1];
	save[1] = ur->regs[2];
	return 0;
}


static int paras_rdv_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	u64 *save = (u64 *)ri->data;
	struct iovec iov;
	struct paras_hdr r;
	u32 seq = 0;
	long result = 0;

	if (!save[0] || !save[1])
		return 0;
	if (save[1] > 8)
		return 0;
	if (copy_from_user(&iov, (void __user *)save[0], sizeof(iov)))
		return 0;
	if (!iov.iov_base || iov.iov_len < sizeof(r))
		return 0;
	if (!paras_take_result(&seq, &result))
		return 0;

	memset(&r, 0, sizeof(r));
	r.m[0] = PM0; r.m[1] = PM1; r.m[2] = PM2; r.m[3] = PM3;
	r.seq = seq;
	r.op = 0;
	r.arg = (u64)result;
	r.sum = paras_sum(&r);
	(void)copy_to_user(iov.iov_base, &r, sizeof(r));
	return 0;
}

static struct kretprobe paras_rdv_krp = {
	.kp.symbol_name = "__arm64_sys_process_vm_readv",
	.entry_handler = paras_rdv_entry,
	.handler = paras_rdv_ret,
	.data_size = 2 * sizeof(u64),
	.maxactive = 32,
};

static int paras_wrv_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = paras_uregs(regs);
	u64 *save = (u64 *)ri->data;

	if (!ur)
		return 0;
	/* x1 = local_iov(要写的源数据在这里的 remote 侧), x3 = remote_iov */
	save[0] = ur->regs[1];
	save[1] = ur->regs[3];
	return 0;
}

static int paras_wrv_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	u64 *save = (u64 *)ri->data;
	struct iovec iov;

	if ((long)regs_return_value(regs) <= 0)
		return 0;
	if (!save[0] || !save[1])
		return 0;
	/* 写场景: local_iov 里装的是请求本身 */
	if (copy_from_user(&iov, (void __user *)save[0], sizeof(iov)))
		return 0;
	(void)paras_try((void __user *)iov.iov_base, iov.iov_len);
	return 0;
}

static struct kretprobe paras_wrv_krp = {
	.kp.symbol_name = "__arm64_sys_process_vm_writev",
	.entry_handler = paras_wrv_entry,
	.handler = paras_wrv_ret,
	.data_size = 2 * sizeof(u64),
	.maxactive = 32,
};

/* ---------------- netd: sendto / recvfrom ---------------- */
static int paras_sendto_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = paras_uregs(regs);
	u64 *save = (u64 *)ri->data;

	if (!ur)
		return 0;   /* entry_handler 返回 0 才能继续走 handler */
	/* x1 = buf, x2 = len */
	save[0] = ur->regs[1];
	save[1] = ur->regs[2];
	return 0;
}

static int paras_sendto_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	u64 *save = (u64 *)ri->data;

	/* sendto 返回已发送字节数; 只有整帧发出才算 */
	if ((long)regs_return_value(regs) < (long)PARAS_HDR_LEN)
		return 0;
	(void)paras_try((void __user *)save[0], save[1]);
	return 0;
}

static struct kretprobe paras_sendto_krp = {
	.kp.symbol_name = "__arm64_sys_sendto",
	.entry_handler = paras_sendto_entry,
	.handler = paras_sendto_ret,
	.data_size = 2 * sizeof(u64),
	.maxactive = 32,
};

static int paras_recvfrom_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = paras_uregs(regs);
	u64 *save = (u64 *)ri->data;

	if (!ur)
		return 0;
	/* x1 = buf, x2 = len */
	save[0] = ur->regs[1];
	save[1] = ur->regs[2];
	return 0;
}

static int paras_recvfrom_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	u64 *save = (u64 *)ri->data;
	long n = (long)regs_return_value(regs);

	if (n < PARAS_HDR_LEN)
		return 0;
	if (save[1] && (u64)n > save[1])
		n = save[1];
	(void)paras_try((void __user *)save[0], (unsigned long)n);
	return 0;
}

static struct kretprobe paras_recvfrom_krp = {
	.kp.symbol_name = "__arm64_sys_recvfrom",
	.entry_handler = paras_recvfrom_entry,
	.handler = paras_recvfrom_ret,
	.data_size = 2 * sizeof(u64),
	.maxactive = 32,
};

/* ---------------- uring: io_uring_enter 寄生 ---------------- */
/*
 * 借用 io_uring_enter() 的扩展参数缓冲 (argp/argsz) 做载荷载体:
 * 用户把 paras_hdr 放进 argp, 调一次 io_uring_enter 即可。内核不关心这次
 * enter 是否成功 —— 我们在返回处读 argp, 魔数不匹配就当普通调用放行。
 *
 * 隐蔽性: 没有任何独立 socket/协议号/设备节点; 只在 io_uring 的既有
 * 调用里夹带。延迟 ~100ns 级, 不产生额外 syscall。
 *
 * 前提: 内核必须开着 CONFIG_IO_URING (Android GKI 默认经常关闭, 或由
 * kernel.io_uring_disabled 运行时禁用)。没开时 kprobe 挂不上, 下面会
 * 明确报 -ENOENT, 刷入器据此回退到 netlink。
 */
static int paras_uring_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = paras_uregs(regs);
	u64 *save = (u64 *)ri->data;

	if (!ur)
		return 0;
	/* io_uring_enter(fd, to_submit, min_complete, flags, argp, argsz)
	 * arm64 wrapper 的 x4 = argp, x5 = argsz */
	save[0] = ur->regs[4];
	save[1] = ur->regs[5];
	return 0;
}

static int paras_uring_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	u64 *save = (u64 *)ri->data;

	(void)regs_return_value(regs);   /* 不关心 enter 是否成功 */
	if (!save[0] || save[1] < PARAS_HDR_LEN)
		return 0;
	(void)paras_try((void __user *)save[0], (unsigned long)save[1]);
	return 0;
}

static struct kretprobe paras_uring_krp = {
	.kp.symbol_name = "__arm64_sys_io_uring_enter",
	.entry_handler = paras_uring_entry,
	.handler = paras_uring_ret,
	.data_size = 2 * sizeof(u64),
	.maxactive = 32,
};

/* ---------------- 挂载/卸载 ---------------- */
#define PARAS_REG_MAX 5
static int paras_reg[PARAS_REG_MAX];

/*
 * 同一路 syscall 在不同内核上有两种可见符号, 签名都是
 * "const struct pt_regs *regs", 所以可以共用同一个 entry/handler:
 *
 *   __arm64_sys_X   arm64 syscall 表直接指向的 wrapper
 *   __se_sys_X      seccomp 包装层(arm64 上同样收 pt_regs *)
 *
 * 只挂 __arm64_sys_X 时, 若该符号被裁掉(TRIM_UNUSED_KSYMS / 内核没开对应
 * CONFIG), 探针就一个都挂不上 -> 寄生通道直接变 off, 用户选了半天没反应。
 * 现在逐个试, 谁在就挂谁。ksys_X / __do_sys_X 签名不同(展开成真实参数),
 * 不能共用 handler, 故意不放进候选。
 */
/* struct kretprobe 的 entry_handler 和 handler 都是 kretprobe_handler_t
 * (没有单独的 kretprobe_entry_handler_t, 5.4/5.10/5.15/6.x 一致) */
static int paras_reg_any(int idx, struct kretprobe *krp,
			 const char *const *syms, int nsyms,
			 kretprobe_handler_t ent,
			 kretprobe_handler_t h, const char *what)
{
	int i;

	for (i = 0; i < nsyms; i++) {
		int r;

		memset(krp, 0, sizeof(*krp));
		krp->kp.symbol_name = syms[i];
		krp->entry_handler = ent;
		krp->handler = h;
		krp->data_size = 2 * sizeof(u64);
		krp->maxactive = 32;

		r = register_kretprobe(krp);
		if (r == 0) {
			paras_reg[idx] = 1;
			pr_info("[wind-paras] %s ok (符号 %s)\n", what, syms[i]);
			return 0;
		}
		krp->kp.addr = NULL;
		pr_info("[wind-paras] %s 挂 %s 失败 %d\n", what, syms[i], r);
	}
	return -ENOENT;
}

static int paras_nreg(void)
{
	int i, n = 0;

	for (i = 0; i < PARAS_REG_MAX; i++)
		n += paras_reg[i] ? 1 : 0;
	return n;
}

/* 候选符号表: __arm64_sys_* 与 __se_sys_* 同签名 (const struct pt_regs *) */
static const char *const syms_rdv[] = {
	"__arm64_sys_process_vm_readv", "__se_sys_process_vm_readv",
};
static const char *const syms_wrv[] = {
	"__arm64_sys_process_vm_writev", "__se_sys_process_vm_writev",
};
static const char *const syms_sendto[] = {
	"__arm64_sys_sendto", "__se_sys_sendto",
};
static const char *const syms_recvfrom[] = {
	"__arm64_sys_recvfrom", "__se_sys_recvfrom",
};
static const char *const syms_uring[] = {
	"__arm64_sys_io_uring_enter", "__se_sys_io_uring_enter",
};

/* 挂一组 (netd: sendto+recvfrom), 返回挂上的个数 */
static int paras_reg_netd(void)
{
	paras_reg_any(2, &paras_sendto_krp, syms_sendto,
		      ARRAY_SIZE(syms_sendto), paras_sendto_entry,
		      paras_sendto_ret, "sendto");
	paras_reg_any(3, &paras_recvfrom_krp, syms_recvfrom,
		      ARRAY_SIZE(syms_recvfrom), paras_recvfrom_entry,
		      paras_recvfrom_ret, "recvfrom");
	return (paras_reg[2] ? 1 : 0) + (paras_reg[3] ? 1 : 0);
}

static int paras_reg_zygote(void)
{
	paras_reg_any(0, &paras_rdv_krp, syms_rdv,
		      ARRAY_SIZE(syms_rdv), paras_rdv_entry,
		      paras_rdv_ret, "process_vm_readv");
	paras_reg_any(1, &paras_wrv_krp, syms_wrv,
		      ARRAY_SIZE(syms_wrv), paras_wrv_entry,
		      paras_wrv_ret, "process_vm_writev");
	return (paras_reg[0] ? 1 : 0) + (paras_reg[1] ? 1 : 0);
}

static int paras_reg_uring(void)
{
	paras_reg_any(4, &paras_uring_krp, syms_uring,
		      ARRAY_SIZE(syms_uring), paras_uring_entry,
		      paras_uring_ret, "io_uring_enter");
	return paras_reg[4] ? 1 : 0;
}

int paras_init(const char *host)
{
	if (!host || !host[0]) {
		strscpy(g_paras_host, "off", sizeof(g_paras_host));
		g_paras_host_id = 0;
		return 0;
	}

	if (!strncmp(host, "zygote", 6)) {
		g_paras_host_id = 1;
		strscpy(g_paras_host, "zygote", sizeof(g_paras_host));
		paras_reg_zygote();
	} else if (!strncmp(host, "netd", 4)) {
		g_paras_host_id = 2;
		strscpy(g_paras_host, "netd", sizeof(g_paras_host));
		paras_reg_netd();
	} else if (!strncmp(host, "uring", 5)) {
		g_paras_host_id = 4;
		strscpy(g_paras_host, "uring", sizeof(g_paras_host));
		paras_reg_uring();
	} else if (!strncmp(host, "all", 3)) {
		g_paras_host_id = 5;
		strscpy(g_paras_host, "all", sizeof(g_paras_host));
		paras_reg_zygote();
		paras_reg_netd();
		paras_reg_uring();
	} else if (!strncmp(host, "both", 4)) {
		g_paras_host_id = 3;
		strscpy(g_paras_host, "both", sizeof(g_paras_host));
		paras_reg_zygote();
		paras_reg_netd();
	} else {
		pr_warn("[wind-paras] 未知 host=%s, 关闭寄生通道\n", host);
		strscpy(g_paras_host, "off", sizeof(g_paras_host));
		g_paras_host_id = 0;
		return -EINVAL;
	}

	/*
	 * 降级: 用户选的通道挂不上时 (最典型是 io_uring —— Android GKI 常见
	 * CONFIG_IO_URING=n 或 kernel.io_uring_disabled 运行时禁用), 不要直接
	 * 变 off。sendto/recvfrom 是网络核心 syscall, 几乎一定在, 拿它兜底,
	 * 保证"选了寄生就有寄生可用"。host_name 写成 "netd*" 标明是降级来的,
	 * 用户从 OP_PARAS_STATE 能看出来。
	 */
	if (paras_nreg() == 0 && g_paras_host_id != 2) {
		pr_warn("[wind-paras] host=%s 一个探针都没挂上, 降级到 netd\n", host);
		g_paras_host_id = 2;
		strscpy(g_paras_host, "netd*", sizeof(g_paras_host));
		paras_reg_netd();
	}

	if (paras_nreg() == 0) {
		pr_err("[wind-paras] host=%s 连 netd 兜底也挂不上, 寄生通道不可用\n", host);
		g_paras_host_id = 0;
		strscpy(g_paras_host, "off", sizeof(g_paras_host));
		return -ENOENT;
	}
	pr_info("[wind-paras] host=%s 探针 %d 个就绪\n",
		g_paras_host, paras_nreg());
	return 0;
}

void paras_exit(void)
{
	if (paras_reg[0]) { unregister_kretprobe(&paras_rdv_krp);    paras_rdv_krp.kp.addr = NULL;    paras_reg[0] = 0; }
	if (paras_reg[1]) { unregister_kretprobe(&paras_wrv_krp);    paras_wrv_krp.kp.addr = NULL;    paras_reg[1] = 0; }
	if (paras_reg[2]) { unregister_kretprobe(&paras_sendto_krp); paras_sendto_krp.kp.addr = NULL; paras_reg[2] = 0; }
	if (paras_reg[3]) { unregister_kretprobe(&paras_recvfrom_krp); paras_recvfrom_krp.kp.addr = NULL; paras_reg[3] = 0; }
	if (paras_reg[4]) { unregister_kretprobe(&paras_uring_krp);   paras_uring_krp.kp.addr = NULL;   paras_reg[4] = 0; }
	strscpy(g_paras_host, "off", sizeof(g_paras_host));
	g_paras_host_id = 0;
}
