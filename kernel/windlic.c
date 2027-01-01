

 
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