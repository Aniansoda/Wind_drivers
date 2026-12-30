#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <asm/sysreg.h>
#include <asm/esr.h>
#include <asm/ptrace.h>
#include <linux/version.h>

#ifndef ESR_ELx_FSC_LEVEL
#define ESR_ELx_FSC_LEVEL 0x3
#endif

#include "ptedbg.h"
#include "memory.h"
#include "resolve.h"
#ifdef WIND_USE_FULL_EMULATOR
#include "ext/arm64_reg.h"
#include "ext/arm64_emulate/emulate_inst.h"
#endif

 

#define PT_BATCH_LIMIT	4096u		 

struct wind_pt_slot {
	struct wind_pt_stat st;
	struct mm_struct *mm;
	struct wind_pte_pin pin;
	pteval_t orig;
	struct task_struct *task;
};

static struct wind_pt_slot g_pt[WIND_PT_MAX];
static DEFINE_MUTEX(g_pt_lock);
static struct kprobe g_sync_kp;
static int g_pt_on;

static struct wind_pt_slot *pt_find_mm(struct mm_struct *mm, u64 va)
{
	int i;

	for (i = 0; i < WIND_PT_MAX; i++) {
		struct wind_pt_slot *s = &g_pt[i];

		if (!s->st.used || s->mm != mm)
			continue;
		if (va >= s->st.va && va < s->st.va + s->st.len)
			return s;
	}
	return NULL;
}

 
static int pt_sync_handler(struct kprobe *kp, struct pt_regs *kregs)
{
	struct pt_regs *regs = (struct pt_regs *)kregs->regs[0];
	struct mm_struct *mm = current->mm;
	struct wind_pt_slot *s;
#ifdef WIND_USE_FULL_EMULATOR
	struct fp_regs *fp;
#endif
	u64 esr, pc;
	u32 ec, fsc;

	if (!regs || !mm)
		return 0;

	esr = read_sysreg(esr_el1);
	ec = (u32)(esr >> ESR_ELx_EC_SHIFT) & 0x3f;
	fsc = (u32)(esr & ESR_ELx_FSC);

	 
	if (ec != ESR_ELx_EC_IABT_LOW && ec != ESR_ELx_EC_DABT_LOW)
		return 0;
	if (fsc != (ESR_ELx_FSC_PERM | ESR_ELx_FSC_LEVEL))
		return 0;

	pc = regs->pc;

	mutex_lock(&g_pt_lock);
	s = pt_find_mm(mm, pc);
	if (!s) {
		mutex_unlock(&g_pt_lock);
		return 0;
	}
	s->st.hits++;
	s->st.last_pc = pc;
	s->st.last_x0 = regs->regs[0];

#ifdef WIND_USE_FULL_EMULATOR
	 
	fp = kmalloc(sizeof(*fp), GFP_ATOMIC);
	if (!fp) {
		mutex_unlock(&g_pt_lock);
		return 0;
	}
	read_all_q_regs(fp);

	 
	{
		u64 page_start = s->st.va & PAGE_MASK;
		u64 page_end = page_start + PAGE_SIZE;
		u32 n;

		for (n = 0; n < PT_BATCH_LIMIT; n++) {
			if (regs->pc < page_start || regs->pc >= page_end)
				break;
			if (!emulate_inst(regs, fp, 0))
				break;	 
		}
	}
	write_all_q_regs(fp);
	kfree(fp);
	mutex_unlock(&g_pt_lock);

	 
	return 1;
#else
	

 
	if (s->pin.valid)
		wind_pte_pin_write(&s->pin, s->st.va, ~(pteval_t)0, s->orig);
	mutex_unlock(&g_pt_lock);
	return 0;
#endif
}

int wind_pt_add(pid_t tgid, u64 va, u64 len, u32 kind)
{
	struct wind_pt_slot *s = NULL;
	struct task_struct *task = NULL;
	struct mm_struct *mm;
	int i, r = -ENOMEM;

	if (!len)
		return -EINVAL;

	mm = wind_get_mm_by_tgid(tgid, &task);
	if (!mm)
		return -ESRCH;

	mutex_lock(&g_pt_lock);
	for (i = 0; i < WIND_PT_MAX; i++) {
		if (!g_pt[i].st.used) {
			s = &g_pt[i];
			break;
		}
	}
	if (!s) {
		r = -ENOSPC;
		goto out;
	}

	r = wind_pte_pin(mm, (unsigned long)va, &s->pin);
	if (r)
		goto out;
	s->orig = wind_pte_pin_get(&s->pin);

	 
	if (kind & WIND_PT_X)
		wind_pte_pin_write(&s->pin, (unsigned long)va, (pteval_t)PTE_UXN, 0);
	if (kind & (WIND_PT_WRITE | WIND_PT_READ))
		wind_pte_pin_write(&s->pin, (unsigned long)va, (pteval_t)PTE_WRITE, 0);

	s->mm = mm;
	s->task = task;
	s->st.used = 1;
	s->st.tgid = tgid;
	s->st.va = va;
	s->st.len = len;
	s->st.kind = kind;
	s->st.hits = 0;
	r = 0;
out:
	mutex_unlock(&g_pt_lock);
	if (r) {
		mmput(mm);
		wind_put_task(task);
	}
	return r;
}

int wind_pt_del(pid_t tgid, u64 va)
{
	struct wind_pt_slot *s;
	int r = -ENOENT;

	mutex_lock(&g_pt_lock);
	s = pt_find_mm(NULL, 0);
	{
	int i;

	for (i = 0; i < WIND_PT_MAX; i++) {
		struct wind_pt_slot *c = &g_pt[i];

		if (c->st.used && c->st.tgid == tgid &&
		    va >= c->st.va && va < c->st.va + c->st.len) {
			s = c;
			break;
		}
	}
	}
	if (s && s->st.used) {
		if (s->pin.valid)
			wind_pte_pin_write(&s->pin, s->st.va, ~(pteval_t)0, s->orig);
		wind_pte_unpin(&s->pin);
		if (s->mm)
			mmput(s->mm);
		wind_put_task(s->task);
		memset(s, 0, sizeof(*s));
		r = 0;
	}
	mutex_unlock(&g_pt_lock);
	return r;
}

 
int wind_pt_release_tgid(pid_t tgid)
{
	int i, n = 0;

	if (tgid <= 0)
		return 0;
	for (i = 0; i < WIND_PT_MAX; i++) {
		if (g_pt[i].st.used && g_pt[i].st.tgid == tgid) {
			if (wind_pt_del(tgid, g_pt[i].st.va) == 0)
				n++;
		}
	}
	return n;
}

void wind_pt_clear(void)
{
	int i;

	for (i = 0; i < WIND_PT_MAX; i++) {
		struct wind_pt_slot *s = &g_pt[i];

		if (!s->st.used)
			continue;
		wind_pt_del(s->st.tgid, s->st.va);
	}
}

int wind_pt_query(struct wind_pt_stat *out, int max)
{
	int i, n = 0;

	if (!out)
		return -EINVAL;

	mutex_lock(&g_pt_lock);
	for (i = 0; i < WIND_PT_MAX && n < max; i++) {
		if (!g_pt[i].st.used)
			continue;
		out[n++] = g_pt[i].st;
	}
	mutex_unlock(&g_pt_lock);
	return n;
}

int wind_pt_init(void)
{
	static const char *const syms[] = {
		"el0t_64_sync_handler", "el0_sync_handler",
		"el0t_32_sync_handler", "el0_sync",
	};
	unsigned long a = wind_resolve_sym_each(syms, ARRAY_SIZE(syms));

	memset(&g_sync_kp, 0, sizeof(g_sync_kp));
	g_sync_kp.pre_handler = pt_sync_handler;
	if (a)
		g_sync_kp.addr = (kprobe_opcode_t *)a;
	else
		g_sync_kp.symbol_name = "el0t_64_sync_handler";

	if (register_kprobe(&g_sync_kp)) {
		pr_info("wind-ptedbg: EL0 同步异常入口挂不上，双页表断点不可用\n");
		return -ENOENT;
	}
	g_pt_on = 1;
	pr_info("wind-ptedbg: 就绪（UXN/RO 影子页 + arm64 模拟器重放）\n");
	return 0;
}

int wind_pt_ensure(void)
{
	if (g_pt_on)
		return 0;
	return wind_pt_init();
}

void wind_pt_exit(void)
{
	if (!g_pt_on)
		return;
	wind_pt_clear();
	unregister_kprobe(&g_sync_kp);
	g_pt_on = 0;
}
