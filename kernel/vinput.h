#ifndef _VINPUT_H_
#define _VINPUT_H_

/*
 * 虚拟触控输入（移植自 lsnbm/Linux-android-arm64 的 virtual_input）
 *
 * 与现有 touch.c 的区别：
 *   - 直接在 input 子系统里注册"虚拟槽位"，不依赖 kgsl/touch 驱动
 *   - 支持多指（槽位分配/回收）、按键位同步
 *   - 上报走 input_mt_* / input_report_*，与真实设备事件同构
 */

#include <linux/types.h>

int  wind_vinput_init(int requested_slots);
int  wind_vinput_event(int slot, int x, int y, bool touching);
int  wind_vinput_active(void);
void wind_vinput_exit(void);

#endif
