/*
 * el0t.h — el0t_64_sync_handler 的共享 inline hook
 *
 * 背景: clonebp 和 pagehook 都需要在 EL0 同步异常入口拿到控制权, 老做法是
 * 各自往 el0t_64_sync_handler 的第一条指令写一个 b <自己的跳板>。两条 b
 * 写在同一地址, 后装的覆盖先装的, 先装的还以为自己生效了; 跳板里回放原
 * 指令时又会跳过另一条 hook。结果是"两个子系统都以为自己挂着, 实际只有
 * 一个生效, 另一个永远不执行", 更糟的是两条都读到了 orig=原指令, 说明
 * 链式关系根本没建立对。
 *
 * 现在改成: 只有 el0t.c 会 patch 那一条指令, clonebp / pagehook 通过
 * wind_el0t_register() 挂回调, 由 wind_el0t_core() 按注册顺序分发。
 * 一个跳板, 一条 b, 永远不会互相覆盖。
 */
#ifndef _WIND_EL0T_H_
#define _WIND_EL0T_H_

#include <linux/types.h>
#include <linux/ptrace.h>

/* 返回 0=放行(照常走原函数), 非0=已处理(跳过原指令, 直接异常返回) */
typedef int (*wind_el0t_fn)(struct pt_regs *uregs);

/* 注册一个 EL0 同步异常处理回调。第一个注册者会装入 inline hook。
 * 重复用同一个 owner 注册会覆盖之前的函数。 */
int  wind_el0t_register(const char *owner, wind_el0t_fn fn);

/* 注销。最后一个注销者会卸载 inline hook 并把原指令写回。 */
void wind_el0t_unregister(const char *owner);

/* inline hook 当前是否生效 (诊断用) */
bool wind_el0t_installed(void);

#endif
