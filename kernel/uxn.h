/*
 * uxn.h —— UXN(EL0 execute-never) 接口
 *
 * 暴露 trapless 断点最底层的那一步给用户态：对任意用户态页直接置/清
 * PTE_UXN(bit54) + PTE_MARK(bit58)，并负责还原与 TLB 刷新。
 * 与 clonebp 的关系：
 *   clonebp = UXN 陷阱 + 槽位 + 命中记录 + 寄存器改写
 *   uxn     = 只做"打标记 / 撤标记 / 查状态"，用来自己实现页级拦截
 *             （例如只关心某页第一次执行、或配合 pagehook 做只读页）
 */
#ifndef _UXN_H_
#define _UXN_H_

#include <linux/types.h>
#include <linux/uaccess.h>

#define UXN_BIT   (1ULL << 54)	/* PTE_UXN: EL0 不可执行 */
#define UXN_MARK  (1ULL << 58)	/* 本驱动私有"已上膛"标记 */

#define UXN_ACTION_QUERY	0
#define UXN_ACTION_ARM		1	/* 置 UXN|MARK，取指即陷入 */
#define UXN_ACTION_DISARM	2	/* 还原原始 PTE           */

#define UXN_MAX_PAGES		16

/* 用户态请求/应答（同一块，0x20 字节） */
struct uxn_request {
	__s32 pid;		/* 目标进程，<=0 表示当前进程     */
	__u32 action;		/* UXN_ACTION_*                  */
	__u64 addr;		/* 页内任意地址（内部按页对齐）   */
	__u64 orig_pte;		/* 出参：ARM 时捕获的原始 PTE     */
	__u32 state;		/* 出参：0=未上膛 1=已上膛        */
	__u32 reserved;
};

int  uxn_module_init(void);
void uxn_module_exit(void);
long uxn_control(void __user *arg);
int  uxn_page_armed(unsigned long va);

#endif /* _UXN_H_ */
