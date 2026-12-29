/*
 * 驱动侧授权校验已整体移除。
 *
 * 责任划分：
 *   - 刷入器（tools/flasher）在落盘前校验授权串/有效期，验不过就不刷；
 *   - wind.ko 本身不再校验任何服务器签发的授权串、密钥与有效期，
 *     加载即用，不再受授权到期影响。
 *
 * 这里保留 wind_lic_* 的接口外形，使 entry.c 等既有调用点无需改动，
 * 所有函数恒等于“已授权”。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include "windlic.h"

#define LIC_STATUS_OK	"ok(driver-check-removed)"

int wind_lic_init(void)
{
	return 0;
}

void wind_lic_exit(void)
{
}

bool wind_lic_ok(void)
{
	return true;
}

int wind_lic_tick(void)
{
	return 0;
}

void wind_lic_status(char *buf, int len)
{
	int n;

	if (!buf || len <= 0)
		return;
	n = scnprintf(buf, len, LIC_STATUS_OK);
	if (n >= len)
		n = len - 1;
	buf[n] = '\0';
}