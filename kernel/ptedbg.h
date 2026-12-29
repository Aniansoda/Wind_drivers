#ifndef _PTEDBG_H_
#define _PTEDBG_H_

/*
 * DPTDBG 双页表断点（移植自 lsnbm/Linux-android-arm64 的 arm64_ptedbg）
 *
 * 参考实现的做法：把目标页的 PTE 换成一张"影子页"，用页表级异常捕获访问，
 * 再用完整的 ARM64 软件模拟器把被拦下的那条指令执行掉，从而对目标完全透明。
 *
 * 两种模式：
 *   默认（WIND_FULL_EMU=0）：命中后临时恢复原 PTE 放行，交原生异常处理完成，
 *       只做命中记录 —— 任何内核/工具链都能编过。
 *   完整模式（WIND_FULL_EMU=1）：用移植来的 arm64_decode + arm64_emulate
 *       取指、解码、执行，改写现场并推进 PC，对目标完全透明；
 *       该模式需要 FP/SIMD 汇编（Q0-Q31），必须同时去掉 -mgeneral-regs-only。
 */

#include <linux/types.h>
#include <linux/mm_types.h>

#define WIND_PT_MAX	8

enum wind_pt_kind {
	WIND_PT_READ  = 1,
	WIND_PT_WRITE = 2,
	WIND_PT_X     = 4,
};

struct wind_pt_stat {
	int   used;
	int   tgid;
	u64   va;
	u64   len;
	u32   kind;
	u64   hits;
	u64   last_pc;
	u64   last_x0;
};

int  wind_pt_add(pid_t tgid, u64 va, u64 len, u32 kind);
int  wind_pt_del(pid_t tgid, u64 va);
void wind_pt_clear(void);
int  wind_pt_release_tgid(pid_t tgid);   /* 目标退出后回收其全部槽位 */
int  wind_pt_query(struct wind_pt_stat *out, int max);
int  wind_pt_init(void);
void wind_pt_exit(void);

#endif
