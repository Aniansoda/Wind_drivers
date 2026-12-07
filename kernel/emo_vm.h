#ifndef _EMO_VM_H_
#define _EMO_VM_H_
#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ptrace.h>
struct emo_sec {
	const char *name;
	u32 off;
	u32 size;
};
struct emo_rel {
	u32 shndx;
	u32 off;
	const char *sym;
	u32 symshndx;
	u64 symval;
	u64 addend;
	u32 type;
};
extern const unsigned char emo_img[];
extern const unsigned emo_img_len;
extern const struct emo_sec emo_secs[];
extern const unsigned emo_sec_cnt;
struct emo_sym {
	const char *name;
	u32 shndx;
	u32 pad;
	u64 val;
};
extern const struct emo_sym emo_syms[];
extern const unsigned emo_sym_cnt;
extern const struct emo_rel emo_rels[];
extern const unsigned emo_rel_cnt;
extern const char *const emo_ext_syms[];
extern const unsigned emo_ext_cnt;
struct emo_ctx {
	u64 regs[31];
	u64 sp;
	u64 pc;
	u8  fpsimd[0x210];
	u64 page_va;
	u64 page_pte;
	void *mm;
};
int  emo_vm_init(void);
void emo_vm_exit(void);
void *emo_vm_sym(const char *name);
void emo_vm_ctx_sync(struct emo_ctx *ctx, struct pt_regs *regs, void *page);
void emo_vm_ctx_regs_out(struct emo_ctx *ctx, struct pt_regs *regs);
int  emo_vm_emulate_batch(struct pt_regs *regs, struct emo_ctx *ctx, u32 flags);
#endif
#endif
