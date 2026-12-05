#ifndef _WIND_LOG_H_
#define _WIND_LOG_H_

/*
 * 生产构建：关闭所有日志输出。
 *
 * 做法是把 pr_* / printk / dev_* 全部重定向到一个空实现。
 * 参数仍然"被使用"（传给内联空函数），所以不会触发 -Wunused。
 * if (0) 保证运行时一次都不执行，编译器会整体优化掉。
 */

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

#define dev_info(dev, fmt, ...)  WIND_LOG(fmt, ##__VA_ARGS__)
#define dev_err(dev, fmt, ...)   WIND_LOG(fmt, ##__VA_ARGS__)
#define dev_warn(dev, fmt, ...)  WIND_LOG(fmt, ##__VA_ARGS__)
#define dev_dbg(dev, fmt, ...)   WIND_LOG(fmt, ##__VA_ARGS__)
#define dev_notice(dev, fmt, ...) WIND_LOG(fmt, ##__VA_ARGS__)

#undef printk
#define printk(fmt, ...) WIND_LOG(fmt, ##__VA_ARGS__)

#endif
