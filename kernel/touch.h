/*
 * touch.h — 内核级触摸注入 (移植自 OX 驱动 touch.c)
 *
 * 直接对目标 input_dev 注入 MT (多点触控) 事件, 不经过 /dev/input,
 * 因此在用户态 /proc/bus/input/devices、getevent 里都看不到额外的
 * 写者; 事件与真实触摸完全同构, 走 input 子系统正常分发路径。
 */
#ifndef _WIND_TOUCH_H_
#define _WIND_TOUCH_H_

#include <linux/types.h>

/* 绑定触摸设备: name 为设备名前缀 (如 "synaptics" / "kddi" / "touch") */
int wind_touch_bind(const char *name);

/* 解绑 */
void wind_touch_unbind(void);

/*
 * 注入一次点击/抬起:
 *   action != 0 : 按下 (down) 并报告坐标
 *   action == 0 : 抬起 (up)
 * 返回 1 = 已注入, 0 = 无设备或无空 slot
 */
int wind_touch_inject(u8 action, u32 x, u32 y);

/* 当前绑定状态: 1=已绑, 0=未绑 */
int wind_touch_bound(void);

void wind_touch_exit(void);

#endif
