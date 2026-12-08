/*
 * ks_api.c —— KS(1) 移植模块的统一入口实现
 *
 * 移植清单（全部来自 /root/workspace/KS(1)，只改了 include 与挂载方式）：
 *   ks_touch.c     <- touch.c        内核级触摸注入（evdev read 钩子 + proxy fops）
 *   ks_touch_v2.c  <- touch_v2.c     内核级触摸注入 v2（input_event kprobe 缓存池）
 *   ks_udp.c       <- udp_capture.c  UDP 抓包（kprobe ip_rcv/udp 路径 + 环形缓冲）
 *   ks_gyro.c      <- gyro.c         libsensorservice uprobe 陀螺仪（与 wind 自带方案并存）
 *   uxn.c          <- 新增           UXN(EL0 不可执行) 页级拦截接口
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": ks-api: " fmt

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "ks_api.h"
#include "ks_touch.h"
#include "ks_touch_v2.h"
#include "ks_udp.h"
#include "ks_gyro.h"
#include "uxn.h"

long ks_api_touch(void __user *arg)
{
	return touch_event(arg);
}

long ks_api_touch_status(void __user *arg)
{
	return touch_get_status(arg);
}

long ks_api_touch_v2(void __user *arg)
{
	return touch_v2_event(arg);
}

long ks_api_ksgyro_setup(void __user *arg)
{
	return ks_gyro_setup(arg);
}

long ks_api_ksgyro_motion(void __user *arg)
{
	return ks_gyro_motion(arg);
}

long ks_api_ksgyro_get(void __user *arg)
{
	return ks_gyro_get(arg);
}

long ks_api_ksgyro_disable(void)
{
	return ks_gyro_disable();
}

long ks_api_udp_init(void __user *arg)
{
	return udp_capture_init(arg);
}

long ks_api_udp_read(void __user *arg)
{
	return udp_capture_read(arg);
}

long ks_api_udp_stop(void)
{
	return udp_capture_stop();
}

long ks_api_uxn(void __user *arg)
{
	return uxn_control(arg);
}

int ks_api_init(void)
{
	int ret;

	uxn_module_init();

	/* uprobe 版陀螺仪：注册失败不影响其它功能，用户态会从 state.result 看到错误 */
	ret = ks_gyro_init();
	if (ret)
		pr_info("ks gyro init: %d (可继续使用 wind 自带 gyro)\n", ret);

	return 0;
}

void ks_api_exit(void)
{
	touch_exit();
	touch_v2_exit();
	udp_capture_exit();
	ks_gyro_exit();
	uxn_module_exit();
}
