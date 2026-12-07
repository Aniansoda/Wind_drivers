#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/ioctl.h>
#include <asm/ptrace.h>
#include "kgsl.h"
#define MAX_HIDDEN_PIDS 64
static pid_t hidden_pids[MAX_HIDDEN_PIDS];
static int hidden_count = 0;
int kgsl_hide_pid(pid_t pid)
{
	int i;
	if (hidden_count >= MAX_HIDDEN_PIDS)
		return -ENOSPC;
	for (i = 0; i < hidden_count; i++)
		if (hidden_pids[i] == pid)
			return 0;
	hidden_pids[hidden_count++] = pid;
	return 0;
}
EXPORT_SYMBOL(kgsl_hide_pid);
bool kgsl_is_hidden(pid_t pid)
{
	int i;
	for (i = 0; i < hidden_count; i++)
		if (hidden_pids[i] == pid)
			return true;
	return false;
}
EXPORT_SYMBOL(kgsl_is_hidden);
struct kgsl_ctx
{
	bool hidden;
};
static int kgsl_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct kgsl_ctx *ctx = (struct kgsl_ctx *)ri->data;
	unsigned int cmd;
	ctx->hidden = false;
	if (!kgsl_is_hidden(current->pid))
		return 0;
#if defined(CONFIG_ARM64)
	cmd = (unsigned int)regs->regs[1];
#elif defined(CONFIG_X86_64)
	cmd = (unsigned int)regs->rsi;
#else
	return 0;
#endif
	if (_IOC_DIR(cmd) & _IOC_READ)
		ctx->hidden = true;
	return 0;
}
static int kgsl_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct kgsl_ctx *ctx = (struct kgsl_ctx *)ri->data;
	if (ctx->hidden)
	{
#if defined(CONFIG_ARM64)
		regs->regs[0] = -EACCES;
#elif defined(CONFIG_X86_64)
		regs->rax = -EACCES;
#endif
	}
	return 0;
}
static struct kretprobe krp_kgsl = {
	.kp.symbol_name = "kgsl_ioctl",
	.entry_handler = kgsl_entry_handler,
	.handler = kgsl_ret_handler,
	.data_size = sizeof(struct kgsl_ctx),
	.maxactive = 64,
};
int kgsl_hook_install(void)
{
	int ret;
	if (krp_kgsl.kp.addr)
		return 0;
	ret = register_kretprobe(&krp_kgsl);
	if (ret < 0)
	{
		return ret;
	}
	return 0;
}
EXPORT_SYMBOL(kgsl_hook_install);
void kgsl_hook_remove(void)
{
	if (krp_kgsl.kp.addr)
		unregister_kretprobe(&krp_kgsl);
	hidden_count = 0;
}
EXPORT_SYMBOL(kgsl_hook_remove);
