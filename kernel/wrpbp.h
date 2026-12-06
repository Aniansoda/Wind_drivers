#ifndef _WRPBP_H_
#define _WRPBP_H_

#include <linux/types.h>
#include "comm.h"   /* WRPBP_* 协议结构 / 常量 / CLONEBP_FREG_MAX */


#ifdef __KERNEL__

struct task_struct;

/* ---- 生命周期 ---- */
int  wrpbp_module_init(void);
void wrpbp_module_exit(void);

/* ---- 对外接口 ---- */
/* OP_WRPBP_SET: ureq 是 WRPBP_SET_REQUEST {pid, point_count, points[]} */
int  wrpbp_set_pid(uint32_t pid_arg, const void __user *ureq);
int  wrpbp_remove(void);
/* OP_WRPBP_SET_VEC: 设内存写回向量 (point_index=-1 全部) */
int  wrpbp_set_vec(int32_t point_index, u32 enable, u32 x, u32 y, u32 z, u32 mask);
/* OP_WRPBP_SET_FREGS: 设浮点寄存器写回 (point_index=-1 全部)。
 * req 是 WRPBP_FREGS_REQUEST, 支持 S/D/Q 全宽 + FPCR 通道。 */
int  wrpbp_set_fregs(const WRPBP_FREGS_REQUEST *req);
int  wrpbp_get_config(WRPBP_CONFIG *out);
/* true = 本内核不接受 exclude_kernel, 已降级为只观察(不回写) */
bool wrpbp_is_observe_only(void);
void wrpbp_set_observe_only(bool on);
int  wrpbp_get_records(uint32_t point_index, uint32_t start_index,
		       HWBP_RECORD *records, uint32_t capacity, uint32_t *count_out);
int  wrpbp_clear_records(int32_t point_index);

#endif /* __KERNEL__ */
#endif /* _WRPBP_H_ */
