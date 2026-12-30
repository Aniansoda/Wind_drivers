#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <asm/sysreg.h>
#include "comm.h"
#include "sym.h"
#include "resolve.h"
#include "compat.h"
#include "memory.h"
#include "el0t.h"
#define WIND_EL0T_MAX 4
struct el0t_client {
	const char *owner;
	wind_el0t_fn fn;
};
static struct el0t_client g_el0t_clients[WIND_EL0T_MAX];
static DEFINE_MUTEX(g_el0t_lock);
static bool g_el0t_inlined;
static unsigned long g_el0t_addr;
static u32 g_el0t_orig_insn;
noinline int wind_el0t_core(struct pt_regs *uregs);
extern void wind_el0t_tramp(void);
noinline __attribute__((no_sanitize("cfi"))) int wind_el0t_core(struct pt_regs *uregs)
{
	int i;
	if (READ_ONCE(g_wind_unloading))
		return 0;
	for (i = 0; i < WIND_EL0T_MAX; i++) {
		wind_el0t_fn fn = READ_ONCE(g_el0t_clients[i].fn);
		if (!fn)
			continue;
		if (fn(uregs))
			return 1;
	}
	return 0;
}
asm(
	".pushsection .text\n"
	".global wind_el0t_tramp\n"
	".align 4\n"
	"wind_el0t_tramp:\n"
	"mov x19, x0\n"
	"mov x20, x30\n"
	"bl wind_el0t_core\n"
	"cbnz w0, 2f\n"
	"mov x0, x19\n"
	"mov x30, x20\n"
	".word 0x00000000\n"
	".word 0x14000000\n"
	"2:\n"
	"mov x0, x19\n"
	"mov x30, x20\n"
	"ret\n"
	".popsection\n"
);
static inline bool el0t_b_imm26(unsigned long target, unsigned long insn_addr,
				u32 *out)
{
	long off = (long)(target - insn_addr);
	if (off & 3)
		return false;
	off >>= 2;
	if (off < -(1L << 25) || off > ((1L << 25) - 1))
		return false;
	*out = 0x14000000u | ((u32)off & 0x03FFFFFF);
	return true;
}
static bool el0t_replayable(u32 insn)
{
	if ((insn & 0x7C000000u) == 0x14000000u)
		return false;
	if ((insn & 0x7E000000u) == 0x34000000u)
		return false;
	if ((insn & 0x7E000000u) == 0x36000000u)
		return false;
	if ((insn & 0xFF000010u) == 0x54000000u)
		return false;
	if ((insn & 0x1F000000u) == 0x10000000u)
		return false;
	if ((insn & 0x3B000000u) == 0x18000000u)
		return false;
	return true;
}
static int el0t_install(void)
{
	unsigned long addr, after;
	u32 orig, bjmp, bentry;
	u32 *tramp = (u32 *)wind_el0t_tramp;
	int r;
	if (g_el0t_inlined)
		return 0;
	addr = wind_resolve_sym("el0t_64_sync_handler");
	if (!addr) {
		pr_err("[el0t] kallsyms 查不到 el0t_64_sync_handler\n");
		return -ENOENT;
	}
	if (kh_copy_from_kernel_nofault(&orig, (void *)addr, sizeof(orig))) {
		pr_err("[el0t] 读首指令失败\n");
		return -EFAULT;
	}
	if (!el0t_replayable(orig)) {
		pr_err("[el0t] 首指令 %08x 是 PC 相对指令, 拒绝回放\n", orig);
		return -EOPNOTSUPP;
	}
	after = addr + 4;
	if (!el0t_b_imm26(after, (unsigned long)&tramp[7], &bjmp)) {
		pr_err("[el0t] 跳板 -> 原函数+4 超出 ±128MB\n");
		return -ERANGE;
	}
	if (!el0t_b_imm26((unsigned long)wind_el0t_tramp, addr, &bentry)) {
		pr_err("[el0t] 原函数 -> 跳板 超出 ±128MB\n");
		return -ERANGE;
	}
	{
		u32 slots[2] = { orig, bjmp };
		r = wind_patch_kernel_text((unsigned long)&tramp[6],
					   slots, sizeof(slots));
		if (r)
			return r;
	}
	g_el0t_orig_insn = orig;
	g_el0t_addr = addr;
	r = wind_patch_kernel_text(addr, &bentry, sizeof(bentry));
	if (r) {
		g_el0t_addr = 0;
		return r;
	}
	g_el0t_inlined = true;
	pr_err("[el0t] 共享 inline hook ok: el0t=%lx orig=%08x bentry=%08x tramp=%lx\n",
	       addr, orig, bentry, (unsigned long)wind_el0t_tramp);
	return 0;
}
static void el0t_uninstall(void)
{
	if (!g_el0t_inlined)
		return;
	if (g_el0t_addr && g_el0t_orig_insn)
		wind_patch_kernel_text(g_el0t_addr, &g_el0t_orig_insn,
				       sizeof(g_el0t_orig_insn));
	g_el0t_inlined = false;
	g_el0t_addr = 0;
	g_el0t_orig_insn = 0;
	pr_err("[el0t] 共享 inline hook 已卸载, 原指令已写回\n");
}
int wind_el0t_register(const char *owner, wind_el0t_fn fn)
{
	int i, slot = -1, used = 0;
	int r;
	if (!fn)
		return -EINVAL;
	mutex_lock(&g_el0t_lock);
	for (i = 0; i < WIND_EL0T_MAX; i++) {
		if (g_el0t_clients[i].fn &&
		    owner && g_el0t_clients[i].owner &&
		    !strcmp(g_el0t_clients[i].owner, owner)) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		for (i = 0; i < WIND_EL0T_MAX; i++) {
			if (!g_el0t_clients[i].fn) {
				slot = i;
				break;
			}
		}
	}
	if (slot < 0) {
		mutex_unlock(&g_el0t_lock);
		pr_err("[el0t] 回调槽已满(%d)\n", WIND_EL0T_MAX);
		return -ENOSPC;
	}
	for (i = 0; i < WIND_EL0T_MAX; i++)
		if (g_el0t_clients[i].fn)
			used++;
	if (!used) {
		r = el0t_install();
		if (r) {
			mutex_unlock(&g_el0t_lock);
			pr_err("[el0t] %s 注册失败: inline hook 装不上 %d\n",
			       owner ? owner : "?", r);
			return r;
		}
	}
	g_el0t_clients[slot].owner = owner;
	WRITE_ONCE(g_el0t_clients[slot].fn, fn);
	mutex_unlock(&g_el0t_lock);
	pr_info("[el0t] 已注册回调 %s (槽 %d)\n", owner ? owner : "?", slot);
	return 0;
}
void wind_el0t_unregister(const char *owner)
{
	int i, left = 0;
	if (!owner)
		return;
	mutex_lock(&g_el0t_lock);
	for (i = 0; i < WIND_EL0T_MAX; i++) {
		if (g_el0t_clients[i].fn && g_el0t_clients[i].owner &&
		    !strcmp(g_el0t_clients[i].owner, owner)) {
			WRITE_ONCE(g_el0t_clients[i].fn, NULL);
			g_el0t_clients[i].owner = NULL;
		}
	}
	for (i = 0; i < WIND_EL0T_MAX; i++)
		if (g_el0t_clients[i].fn)
			left++;
	if (!left)
		el0t_uninstall();
	mutex_unlock(&g_el0t_lock);
	pr_info("[el0t] 已注销回调 %s (剩余 %d)\n", owner, left);
}
bool wind_el0t_installed(void)
{
	return g_el0t_inlined;
}
