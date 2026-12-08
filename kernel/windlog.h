#ifndef _WIND_LOG_H_
#define _WIND_LOG_H_
#include <linux/printk.h>
#include <linux/types.h>
static inline __printf(1, 2) void __wind_log_sink(const char *fmt, ...)
{
}
#define WIND_LOG(fmt, ...)						\
	do {								\
		if (0)							\
			__wind_log_sink(fmt, ##__VA_ARGS__);		\
	} while (0)
#undef pr_info
#undef pr_err
#undef pr_warn
#undef pr_debug
#undef pr_notice
#undef pr_cont
#undef pr_alert
#undef pr_crit
#undef pr_emerg
#define pr_info(fmt, ...)   WIND_LOG(fmt, ##__VA_ARGS__)
#define pr_err(fmt, ...)    WIND_LOG(fmt, ##__VA_ARGS__)
#define pr_warn(fmt, ...)   WIND_LOG(fmt, ##__VA_ARGS__)
#define pr_debug(fmt, ...)  WIND_LOG(fmt, ##__VA_ARGS__)
#define pr_notice(fmt, ...) WIND_LOG(fmt, ##__VA_ARGS__)
#define pr_cont(fmt, ...)   WIND_LOG(fmt, ##__VA_ARGS__)
#define pr_alert(fmt, ...)  WIND_LOG(fmt, ##__VA_ARGS__)
#define pr_crit(fmt, ...)   WIND_LOG(fmt, ##__VA_ARGS__)
#define pr_emerg(fmt, ...)  WIND_LOG(fmt, ##__VA_ARGS__)
#undef dev_info
#undef dev_err
#undef dev_warn
#undef dev_dbg
#undef dev_notice
#undef printk
#define printk(fmt, ...) WIND_LOG(fmt, ##__VA_ARGS__)
/*
 * 4.9 的 include/linux/device.h 里 dev_notice()/dev_warn() 等还是"函数原型"，
 * 在这里用同名宏顶掉会让原型变成 do{}while(0)，直接编译失败；而且 dev_* 在
 * 本驱动里用量极小。所以只压 pr_*，dev_* 保持内核原样。
 */
#endif
