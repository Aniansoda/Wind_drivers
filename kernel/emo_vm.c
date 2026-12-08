#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/ptrace.h>
#include <linux/string.h>
#include "sym.h"
#include "emo_vm.h"
static void *emo_img_mem;
static u64 emo_base[64];
static u64 emo_ext[128];
static int (*emo_batch_fn)(struct pt_regs *, struct emo_ctx *, u32);
#define R_ABS64		257
#define R_PREL32	261
#define R_ADR_PREL_PG_HI21 275
#define R_ADD_ABS_LO12_NC  277
#define R_LDST8_LO12	278
#define R_JUMP26	282
#define R_CALL26	283
#define R_LDST64_LO12	285
#define R_LDST128_LO12	286
static u64 emo_ext_addr(const char *name)
{
	unsigned i;
	for (i = 0; i < emo_ext_cnt; i++)
		if (!strcmp(emo_ext_syms[i], name))
			return emo_ext[i];
	return 0;
}
static void emo_patch_imm(u32 *insn, u32 imm, u32 bits, u32 shift)
{
	u32 mask = (bits >= 32) ? 0xffffffffu : ((1u << bits) - 1);
	*insn = (*insn & ~(mask << shift)) | ((imm & mask) << shift);
}
static int emo_relocate(void)
{
	unsigned i;
	for (i = 0; i < emo_rel_cnt; i++) {
		const struct emo_rel *r = &emo_rels[i];
		u64 S, P, A = r->addend;
		u32 *ip;
		if (r->shndx >= emo_sec_cnt || !emo_base[r->shndx])
			continue;
		if (r->sym)
			S = emo_ext_addr(r->sym);
		else if (r->symshndx < emo_sec_cnt)
			S = emo_base[r->symshndx] + r->symval;
		else
			S = 0;
		if (!S && r->type != R_PREL32)
			continue;
		P = emo_base[r->shndx] + r->off;
		ip = (u32 *)P;
		switch (r->type) {
		case R_ABS64:
			*(u64 *)P = S + A;
			break;
		case R_PREL32:
			*(s32 *)P = (s32)((S + A) - P);
			break;
		case R_ADR_PREL_PG_HI21: {
			s64 d = (s64)((S + A) & ~0xfffULL) - (s64)(P & ~0xfffULL);
			u32 imm = (u32)((d >> 12) & 0x1fffff);
			emo_patch_imm(ip, imm & 3, 2, 29);
			emo_patch_imm(ip, imm >> 2, 19, 5);
			break;
		}
		case R_ADD_ABS_LO12_NC:
		case R_LDST8_LO12:
			emo_patch_imm(ip, (u32)((S + A) & 0xfff), 12, 10);
			break;
		case R_LDST64_LO12:
			emo_patch_imm(ip, (u32)(((S + A) & 0xfff) >> 3), 12, 10);
			break;
		case R_LDST128_LO12:
			emo_patch_imm(ip, (u32)(((S + A) & 0xfff) >> 4), 12, 10);
			break;
		case R_JUMP26:
		case R_CALL26:
			emo_patch_imm(ip, (u32)(((S + A) - P) >> 2), 26, 0);
			break;
		default:
			break;
		}
	}
	return 0;
}
void *emo_vm_sym(const char *name)
{
	unsigned i;
	for (i = 0; i < emo_sym_cnt; i++) {
		if (!strcmp(emo_syms[i].name, name) &&
		    emo_syms[i].shndx < emo_sec_cnt)
			return (void *)(emo_base[emo_syms[i].shndx] +
					emo_syms[i].val);
	}
	return NULL;
}
int emo_vm_init(void)
{
	unsigned i;
	u64 size = 0, n;
	void *(*mod_alloc)(unsigned long);
	for (i = 0; i < emo_sec_cnt; i++)
		size = max_t(u64, size, (u64)emo_secs[i].off + emo_secs[i].size);
	size = (size + PAGE_SIZE - 1) & PAGE_MASK;
	mod_alloc = (void *(*)(unsigned long))wind_kallsyms_lookup_name("module_alloc");
	if (!mod_alloc)
		return -ENOENT;
	emo_img_mem = mod_alloc((unsigned long)size);
	if (!emo_img_mem)
		return -ENOMEM;
	memset(emo_img_mem, 0, size);
	n = min_t(u64, size, (u64)emo_img_len);
	memcpy(emo_img_mem, emo_img, n);
	for (i = 0; i < emo_sec_cnt && i < ARRAY_SIZE(emo_base); i++)
		emo_base[i] = emo_img_mem ? (u64)emo_img_mem + emo_secs[i].off : 0;
	emo_base[0] = 0;
	for (i = 0; i < emo_ext_cnt && i < ARRAY_SIZE(emo_ext); i++)
		emo_ext[i] = wind_kallsyms_lookup_name(emo_ext_syms[i]);
	emo_relocate();
	emo_batch_fn = (void *)emo_vm_sym("emulate_insn_batch");
	pr_info("[emo_vm] span=%lluB img=%uB secs=%u relocs=%u ext=%u batch=%px\n",
		size, emo_img_len, emo_sec_cnt, emo_rel_cnt, emo_ext_cnt,
		emo_batch_fn);
	return emo_batch_fn ? 0 : -ENOENT;
}
void emo_vm_exit(void)
{
	emo_batch_fn = NULL;
	if (emo_img_mem) {
		vfree(emo_img_mem);
		emo_img_mem = NULL;
	}
}
void emo_vm_ctx_sync(struct emo_ctx *ctx, struct pt_regs *regs, void *page)
{
	int i;
	memset(ctx, 0, sizeof(*ctx));
	for (i = 0; i < 31; i++)
		ctx->regs[i] = regs->regs[i];
	ctx->sp = regs->sp;
	ctx->pc = regs->pc;
	if (wind_fpsimd_preserve_current_state())
		memcpy(ctx->fpsimd, &kh_fpsimd_state(current->thread),
		       sizeof(ctx->fpsimd));
	ctx->page_va = regs->pc & ~0xfffULL;
	ctx->page_pte = page ? *(u64 *)page : 0;
	ctx->mm = current->mm;
}
void emo_vm_ctx_regs_out(struct emo_ctx *ctx, struct pt_regs *regs)
{
	int i;
	for (i = 0; i < 31; i++)
		regs->regs[i] = ctx->regs[i];
	regs->sp = ctx->sp;
	regs->pc = ctx->pc;
}
int emo_vm_emulate_batch(struct pt_regs *regs, struct emo_ctx *ctx, u32 flags)
{
	if (!emo_batch_fn)
		return -ENODEV;
	return emo_batch_fn(regs, ctx, flags);
}
