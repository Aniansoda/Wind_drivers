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
#include "nlcomm.h"
extern bool g_wind_unloading;
struct paras_hdr {
	u8  m[4];
	u32 seq;
	u32 op;
	u64 arg;
	u32 sum;
} __packed;
#define PARAS_HDR_LEN 24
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
struct paras_cpu {
	int depth;
	u64 hits;
	u64 reqs;
	u64 bad;
	u64 noctx;
};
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
static noinline int paras_try(void __user *buf, unsigned long len)
{
	struct paras_cpu *c = paras_slot();
	struct paras_hdr h;
	long ret;
	if (!buf || len < PARAS_HDR_LEN)
		return 0;
	if (READ_ONCE(g_wind_unloading))
		return 0;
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
static int paras_sendto_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = paras_uregs(regs);
	u64 *save = (u64 *)ri->data;
	if (!ur)
		return 0;
	save[0] = ur->regs[1];
	save[1] = ur->regs[2];
	return 0;
}
static int paras_sendto_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	u64 *save = (u64 *)ri->data;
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
static int paras_uring_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = paras_uregs(regs);
	u64 *save = (u64 *)ri->data;
	if (!ur)
		return 0;
	save[0] = ur->regs[4];
	save[1] = ur->regs[5];
	return 0;
}
static int paras_uring_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	u64 *save = (u64 *)ri->data;
	(void)regs_return_value(regs);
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
#define PARAS_REG_MAX 5
static int paras_reg[PARAS_REG_MAX];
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
