#ifndef _WIND_ABI_H_
#define _WIND_ABI_H_

#include <linux/types.h>

/*
 * 结构体布局照原版 ABI（从 DWARF 核对字段偏移）。
 *
 * 协议分区（避免与 RT 对接头冲突）：
 *   原版 RT ：ioctl cmd = 0x259 + op（op 0..0x1d）
 *   本驱动  ：ioctl cmd = WIND_OP_BASE(0x574E0000) + op
 * 我们只实现自己这套，不复刻 0x259 段；原版命令字仅作逆向参考，
 * 本文件不定义任何 0x259 相关符号，防止被代码误用。
 * 对应操作码见 comm.h：OP_READ_MEM/OP_WRITE_MEM/OP_MODULE_BASE/OP_STATS/
 * OP_BRK_ARM/OP_BRK_DISARM/OP_BRK_HITS/OP_BRK_CLEAR。
 *
 * 原版通道协议 ABI。
 * 全部结构与偏移来自原版模块的 DWARF（.debug_info），不是推测：
 *   HOOK_ATTACH 16 / HOOK_STATUS 72 / COPY_MEMORY 32 / MODULE_BASE 32
 *   HOOK_READ_REG 24 / BRK_BP_INFO 360 / HW_BP_INFO 360
 *   REGS_INFO 272 / BRK_HIT_ITEM 296 / HWBP_HIT_ITEM 296
 *
 * 命令字：ioctl cmd = 0x259 + op，op ∈ [0, 0x1d]（30 个），
 * 由 my_sys_ioctl_replace 的 sub w9,#0x259 / cmp w9,#0x1d 确认。
 */


/* 断点类型 */

struct wind_abi_attach {
	s32 pid;		/*   0 */
	u64 target_addr;	/*   8 */
} __packed;			/* 16 */

struct wind_abi_status {
	u8  active;		/*   0 */
	u8  armed;		/*   1 */
	s32 pid;		/*   4 */
	u64 vaddr;		/*   8 */
	u64 target_addr;	/*  16 */
	float rot[3];		/*  24 */
	float stack_rot[3];	/*  36 */
	u32 stack_count;	/*  48 */
	u32 stack_offset;	/*  52 */
	u64 hit_count;		/*  56 */
	u64 captured_x0;	/*  64 */
} __packed;			/* 72 */

struct wind_abi_copy_mem {
	s32 pid;		/*   0 */
	u64 addr;		/*   8 */
	u64 buffer;		/*  16 */
	u64 size;		/*  24 */
} __packed;			/* 32 */

struct wind_abi_module_base {
	s32  pid;		/*   0 */
	char *name;		/*   8 */
	u64  base;		/*  16 */
	s32  index;		/*  24 */
} __packed;			/* 32 */

struct wind_abi_read_reg {
	s32 reg_idx;		/*   0 */
	u64 value;		/*   8 */
	u64 hit_count;		/*  16 */
} __packed;			/* 24 */

struct wind_abi_regs {
	u64 regs[31];		/*   0 .. 247 */
	u64 sp;			/* 248 */
	u64 pc;			/* 256 */
	u64 pstate;		/* 264 */
} __packed;			/* 272 */

struct wind_abi_brk_info {
	s32  pid;		/*   0 */
	u64  addr;		/*   8 */
	s32  type;		/*  16 */
	s32  len;		/*  20 */
	s32  is_write_gp_regs;	/*  24 */
	s32  gp_reg_count;	/*  28 */
	u32  gp_reg_indices[10];	/*  32 */
	u64  gp_reg_values[10];	/*  72 */
	s32  is_write_fp_regs;	/* 152 */
	s32  fp_reg_count;	/* 156 */
	u32  fp_reg_indices[8];	/* 160 */
	u64  fp_reg_values[8];	/* 192 */
	s32  is_write_hw_addr;	/* 256 */
	u64  hw_addr;		/* 264 */
	s32  alignment_mask;	/* 272 */
	s32  reserved[21];	/* 276 .. 359 */
} __packed;			/* 360 */

struct wind_abi_hit_item {
	u64 task_id;		/*   0 */
	u64 hit_addr;		/*   8 */
	u64 hit_time;		/*  16 */
	struct wind_abi_regs regs;	/* 24 */
} __packed;			/* 296 */

struct wind_abi_set_rot {
	float rot[3];		/*   0 */
	float stack_rot[3];	/*  12 */
	u32   stack_count;	/*  24 */
	u32   stack_offset;	/*  28 */
	u64   reserved[4];	/*  32 .. 67 */
} __packed;			/* 68 */


/*
 * 操作码 → 原版处理函数（由 my_sys_ioctl_replace 的跳表 .rodata+0x3a48
 * 解出 30 项，再逐个看各 case 的调用目标确认）。
 */

#endif
