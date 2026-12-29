#define pr_fmt(fmt) KBUILD_MODNAME ": ks-api: " fmt

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "api.h"
#include "touch.h"
#include "udp.h"
#include "gyro.h"
#include "uxn.h"
#include "vinput.h"
#include "ks_abi.h"

/*
 * 触摸方案选择
 *   touch=0        关闭触摸注入
 *   touch=1 mode=0 接管：hook 真实触摸设备的 read，替换事件（touch.c）
 *   touch=1 mode=1 新建：自建 input_dev 上报（vinput.c）
 */
static int g_touch_on;
static int g_touch_mode;
module_param_named(touch, g_touch_on, int, 0644);
module_param_named(touch_mode, g_touch_mode, int, 0644);
MODULE_PARM_DESC(touch, "1=开启触摸注入 0=关闭");
MODULE_PARM_DESC(touch_mode, "0=接管真实触摸设备 1=新建虚拟触控设备");


long ks_api_touch(void __user *arg)
{
	struct touch_event_req req;
	long r;

	if (!g_touch_on)
		return -EOPNOTSUPP;
	if (g_touch_mode == 0)
		return touch_event(arg);

	/* 新建模式：自己维护 input_dev，不碰厂商驱动 */
	if (!wind_vinput_active()) {
		r = wind_vinput_init(0);
		if (r)
			return r;
	}
	if (!arg)
		return -EINVAL;
	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	return wind_vinput_event(req.slot, req.x, req.y, req.down != 0);
}

long ks_api_touch_status(void __user *arg)
{
	return touch_get_status(arg);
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

	ret = ks_gyro_init();
	if (ret)
		pr_info("ks gyro init: %d (可继续使用 wind 自带 gyro)\n", ret);

	return 0;
}

void ks_api_exit(void)
{
	touch_exit();
	udp_capture_exit();
	ks_gyro_exit();
	uxn_module_exit();
}
