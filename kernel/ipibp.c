#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/smp.h>
#include <linux/sched.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/atomic.h>
#include <asm/sysreg.h>
#include <asm/ptrace.h>
#include "compat.h"
#include "comm.h"
#include "sym.h"
#include "ipibp.h"

#define PFX "[wind-ipibp] "
#define IPIBP_MDSCR_MDE		(1ULL << 13)
#define IPIBP_MDSCR_KDE		(1ULL << 15)

struct ipibp_point {
	u64 addr;
	u32 ctl;
	bool on;
	atomic_t hits;
	u64 last_pc;
};

static struct ipibp_point g_pts[IPIBP_MAX_POINTS];
static struct kprobe g_dbg_kp;
static bool g_reg;
 
static bool g_ipibp_inited;

struct ipibp_wr {
	u32 idx;
	u64 val;
	int err;
};

static void ipibp_wr_on_cpu(void *info)
{
	struct ipibp_wr *w = info;
	u64 val = w->val;

	if (w->idx >= 64) {
		w->err = -EINVAL;
		return;
	}
	switch (w->idx) {
	case 0:
		asm volatile("msr dbgbvr0_el1, %0" :: "r"(val));
		break;
	case 1:
		asm volatile("msr dbgbvr1_el1, %0" :: "r"(val));
		break;
	case 2:
		asm volatile("msr dbgbvr2_el1, %0" :: "r"(val));
		break;
	case 3:
		asm volatile("msr dbgbvr3_el1, %0" :: "r"(val));
		break;
	case 4:
		asm volatile("msr dbgbvr4_el1, %0" :: "r"(val));
		break;
	case 5:
		asm volatile("msr dbgbvr5_el1, %0" :: "r"(val));
		break;
	case 6:
		asm volatile("msr dbgbvr6_el1, %0" :: "r"(val));
		break;
	case 7:
		asm volatile("msr dbgbvr7_el1, %0" :: "r"(val));
		break;
	case 8:
		asm volatile("msr dbgbvr8_el1, %0" :: "r"(val));
		break;
	case 9:
		asm volatile("msr dbgbvr9_el1, %0" :: "r"(val));
		break;
	case 10:
		asm volatile("msr dbgbvr10_el1, %0" :: "r"(val));
		break;
	case 11:
		asm volatile("msr dbgbvr11_el1, %0" :: "r"(val));
		break;
	case 12:
		asm volatile("msr dbgbvr12_el1, %0" :: "r"(val));
		break;
	case 13:
		asm volatile("msr dbgbvr13_el1, %0" :: "r"(val));
		break;
	case 14:
		asm volatile("msr dbgbvr14_el1, %0" :: "r"(val));
		break;
	case 15:
		asm volatile("msr dbgbvr15_el1, %0" :: "r"(val));
		break;
	case 16:
		asm volatile("msr dbgbcr0_el1, %0" :: "r"(val));
		break;
	case 17:
		asm volatile("msr dbgbcr1_el1, %0" :: "r"(val));
		break;
	case 18:
		asm volatile("msr dbgbcr2_el1, %0" :: "r"(val));
		break;
	case 19:
		asm volatile("msr dbgbcr3_el1, %0" :: "r"(val));
		break;
	case 20:
		asm volatile("msr dbgbcr4_el1, %0" :: "r"(val));
		break;
	case 21:
		asm volatile("msr dbgbcr5_el1, %0" :: "r"(val));
		break;
	case 22:
		asm volatile("msr dbgbcr6_el1, %0" :: "r"(val));
		break;
	case 23:
		asm volatile("msr dbgbcr7_el1, %0" :: "r"(val));
		break;
	case 24:
		asm volatile("msr dbgbcr8_el1, %0" :: "r"(val));
		break;
	case 25:
		asm volatile("msr dbgbcr9_el1, %0" :: "r"(val));
		break;
	case 26:
		asm volatile("msr dbgbcr10_el1, %0" :: "r"(val));
		break;
	case 27:
		asm volatile("msr dbgbcr11_el1, %0" :: "r"(val));
		break;
	case 28:
		asm volatile("msr dbgbcr12_el1, %0" :: "r"(val));
		break;
	case 29:
		asm volatile("msr dbgbcr13_el1, %0" :: "r"(val));
		break;
	case 30:
		asm volatile("msr dbgbcr14_el1, %0" :: "r"(val));
		break;
	case 31:
		asm volatile("msr dbgbcr15_el1, %0" :: "r"(val));
		break;
	case 32:
		asm volatile("msr dbgwvr0_el1, %0" :: "r"(val));
		break;
	case 33:
		asm volatile("msr dbgwvr1_el1, %0" :: "r"(val));
		break;
	case 34:
		asm volatile("msr dbgwvr2_el1, %0" :: "r"(val));
		break;
	case 35:
		asm volatile("msr dbgwvr3_el1, %0" :: "r"(val));
		break;
	case 36:
		asm volatile("msr dbgwvr4_el1, %0" :: "r"(val));
		break;
	case 37:
		asm volatile("msr dbgwvr5_el1, %0" :: "r"(val));
		break;
	case 38:
		asm volatile("msr dbgwvr6_el1, %0" :: "r"(val));
		break;
	case 39:
		asm volatile("msr dbgwvr7_el1, %0" :: "r"(val));
		break;
	case 40:
		asm volatile("msr dbgwvr8_el1, %0" :: "r"(val));
		break;
	case 41:
		asm volatile("msr dbgwvr9_el1, %0" :: "r"(val));
		break;
	case 42:
		asm volatile("msr dbgwvr10_el1, %0" :: "r"(val));
		break;
	case 43:
		asm volatile("msr dbgwvr11_el1, %0" :: "r"(val));
		break;
	case 44:
		asm volatile("msr dbgwvr12_el1, %0" :: "r"(val));
		break;
	case 45:
		asm volatile("msr dbgwvr13_el1, %0" :: "r"(val));
		break;
	case 46:
		asm volatile("msr dbgwvr14_el1, %0" :: "r"(val));
		break;
	case 47:
		asm volatile("msr dbgwvr15_el1, %0" :: "r"(val));
		break;
	case 48:
		asm volatile("msr dbgwcr0_el1, %0" :: "r"(val));
		break;
	case 49:
		asm volatile("msr dbgwcr1_el1, %0" :: "r"(val));
		break;
	case 50:
		asm volatile("msr dbgwcr2_el1, %0" :: "r"(val));
		break;
	case 51:
		asm volatile("msr dbgwcr3_el1, %0" :: "r"(val));
		break;
	case 52:
		asm volatile("msr dbgwcr4_el1, %0" :: "r"(val));
		break;
	case 53:
		asm volatile("msr dbgwcr5_el1, %0" :: "r"(val));
		break;
	case 54:
		asm volatile("msr dbgwcr6_el1, %0" :: "r"(val));
		break;
	case 55:
		asm volatile("msr dbgwcr7_el1, %0" :: "r"(val));
		break;
	case 56:
		asm volatile("msr dbgwcr8_el1, %0" :: "r"(val));
		break;
	case 57:
		asm volatile("msr dbgwcr9_el1, %0" :: "r"(val));
		break;
	case 58:
		asm volatile("msr dbgwcr10_el1, %0" :: "r"(val));
		break;
	case 59:
		asm volatile("msr dbgwcr11_el1, %0" :: "r"(val));
		break;
	case 60:
		asm volatile("msr dbgwcr12_el1, %0" :: "r"(val));
		break;
	case 61:
		asm volatile("msr dbgwcr13_el1, %0" :: "r"(val));
		break;
	case 62:
		asm volatile("msr dbgwcr14_el1, %0" :: "r"(val));
		break;
	case 63:
		asm volatile("msr dbgwcr15_el1, %0" :: "r"(val));
		break;	default:
		w->err = -EINVAL;
		break;
	}
	isb();
}

static u64 g_mdscr_saved[NR_CPUS];
static bool g_mdscr_saved_ok[NR_CPUS];

static void ipibp_prime_on_cpu(void *info)
{
	u64 mdscr;
	int cpu = smp_processor_id();
	(void)info;

	asm volatile("msr osdlr_el1, xzr" ::: "memory");
	asm volatile("msr oslar_el1, xzr" ::: "memory");
	isb();
	mdscr = read_sysreg(mdscr_el1);
	if (!g_mdscr_saved_ok[cpu]) {
		g_mdscr_saved[cpu] = mdscr;
		g_mdscr_saved_ok[cpu] = true;
	}
	mdscr |= IPIBP_MDSCR_MDE | IPIBP_MDSCR_KDE;
	write_sysreg(mdscr, mdscr_el1);
	isb();
}

static void ipibp_unprime_on_cpu(void *info)
{
	int cpu = smp_processor_id();
	(void)info;

	if (!g_mdscr_saved_ok[cpu])
		return;
	write_sysreg(g_mdscr_saved[cpu], mdscr_el1);
	isb();
	g_mdscr_saved_ok[cpu] = false;
}

static void ipibp_unprime_all(void)
{
	int cpu;

	for_each_online_cpu(cpu)
		smp_call_function_single(cpu, ipibp_unprime_on_cpu, NULL, 1);
}

static int ipibp_cpu_wr(int cpu, u32 idx, u64 val)
{
	struct ipibp_wr w = { .idx = idx, .val = val, .err = 0 };

	if (smp_call_function_single(cpu, ipibp_wr_on_cpu, &w, 1) != 0)
		return -EIO;
	return w.err;
}

static void ipibp_prime_all(void)
{
	int cpu;

	for_each_online_cpu(cpu)
		smp_call_function_single(cpu, ipibp_prime_on_cpu, NULL, 1);
}

static int ipibp_program(int slot, bool on)
{
	int cpu, ret = 0;

	if (slot < 0 || slot >= IPIBP_MAX_POINTS)
		return -EINVAL;
	for_each_online_cpu(cpu) {
		int r = ipibp_cpu_wr(cpu, IPIBP_IDX_BVR + slot, g_pts[slot].addr);

		if (!r)
			r = ipibp_cpu_wr(cpu, IPIBP_IDX_BCR + slot,
					 on ? (g_pts[slot].ctl | IPIBP_BCR_E) : 0);
		if (r)
			ret = r;
	}
	return ret;
}

static noinline int ipibp_dbg_pre(struct kprobe *kp, struct pt_regs *regs)
{
	unsigned long esr = read_sysreg(esr_el1);
	unsigned long pc = instruction_pointer(regs);
	int i;

	(void)kp;
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (((esr >> 26) & 0x3f) != 0x30 && ((esr >> 26) & 0x3f) != 0x34)
		return 0;
	if (!READ_ONCE(g_reg))
		return 0;

	for (i = 0; i < IPIBP_MAX_POINTS; i++) {
		if (!g_pts[i].on)
			continue;
		if (pc < g_pts[i].addr || pc > g_pts[i].addr + 8)
			continue;
		atomic_inc(&g_pts[i].hits);
		g_pts[i].last_pc = pc;
		break;
	}
	return 0;
}

long ipibp_control(void __user *uarg)
{
	struct ipibp_req req;
	struct ipibp_stat st;
	int i;

	if (!uarg)
		return -EINVAL;
	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;

	switch (req.action) {
	case IPIBP_ACT_SET:
		if (req.slot >= IPIBP_MAX_POINTS || !req.addr)
			return -EINVAL;
		g_pts[req.slot].addr = req.addr;
		g_pts[req.slot].ctl = req.ctl ? req.ctl : IPIBP_BCR_PMC;
		g_pts[req.slot].on = true;
		atomic_set(&g_pts[req.slot].hits, 0);
		ipibp_prime_all();
		return ipibp_program(req.slot, true);
	case IPIBP_ACT_ENABLE:
		if (req.slot >= IPIBP_MAX_POINTS || !g_pts[req.slot].addr)
			return -EINVAL;
		g_pts[req.slot].on = true;
		ipibp_prime_all();
		return ipibp_program(req.slot, true);
	case IPIBP_ACT_DISABLE:
		if (req.slot >= IPIBP_MAX_POINTS)
			return -EINVAL;
		if (!g_pts[req.slot].on && !g_pts[req.slot].addr) {
			g_pts[req.slot].on = false;
			return 0;
		}
		g_pts[req.slot].on = false;
		return ipibp_program(req.slot, false);
	case IPIBP_ACT_CLEAR:
		for (i = 0; i < IPIBP_MAX_POINTS; i++) {
			if (!g_pts[i].on && !g_pts[i].addr)
				continue;
			g_pts[i].on = false;
			(void)ipibp_program(i, false);
			g_pts[i].addr = 0;
		}
		return 0;
	case IPIBP_ACT_QUERY:
		memset(&st, 0, sizeof(st));
		st.online = num_online_cpus();
		for (i = 0; i < IPIBP_MAX_POINTS; i++) {
			if (!g_pts[i].addr)
				continue;
			st.cnt++;
			st.hits[i] = (u64)atomic_read(&g_pts[i].hits);
			st.pc[i] = g_pts[i].last_pc;
			st.enable[i] = g_pts[i].on ? 1 : 0;
		}
		if (copy_to_user(uarg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	default:
		return -EINVAL;
	}
}

static int ipibp_probe_on = 0;
module_param_named(ipibp_probe, ipibp_probe_on, int, 0444);

int ipibp_init(void)
{
	memset(&g_pts, 0, sizeof(g_pts));

	memset(&g_dbg_kp, 0, sizeof(g_dbg_kp));
	g_dbg_kp.symbol_name = "do_debug_exception";
	g_dbg_kp.pre_handler = ipibp_dbg_pre;
	if (!ipibp_probe_on) {
		pr_warn(PFX "ipibp_probe=0 跳过装探针\n");
	} else if (register_kprobe(&g_dbg_kp) != 0) {
		pr_warn(PFX "do_debug_exception 挂不上, 命中将无法记录\n");
		g_dbg_kp.addr = NULL;
	}
	WRITE_ONCE(g_ipibp_inited, true);
	WRITE_ONCE(g_reg, true);
	pr_info(PFX "IPI 断点就绪, cpu=%d\n", num_online_cpus());
	return 0;
}

void ipibp_exit(void)
{
	int i;

	if (!READ_ONCE(g_ipibp_inited))
		return;		 

	WRITE_ONCE(g_reg, false);
	if (g_dbg_kp.addr) {
		unregister_kprobe(&g_dbg_kp);
		g_dbg_kp.addr = NULL;
	}
	for (i = 0; i < IPIBP_MAX_POINTS; i++) {
		if (!g_pts[i].on && !g_pts[i].addr)
			continue;
		g_pts[i].on = false;
		(void)ipibp_program(i, false);
		g_pts[i].addr = 0;
	}
	ipibp_unprime_all();
	pr_info(PFX "已清理（断点寄存器与 MDSCR 全部还原）\n");
}
