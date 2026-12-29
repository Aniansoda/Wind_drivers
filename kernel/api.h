#ifndef _KS_API_H_
#define _KS_API_H_

#include <linux/types.h>
#include <linux/uaccess.h>

long ks_api_touch(void __user *arg);
long ks_api_touch_status(void __user *arg);

long gyro_api_setup(void __user *arg);
long gyro_api_motion(void __user *arg);
long gyro_api_get(void __user *arg);
long gyro_api_disable(void);

long ks_api_udp_init(void __user *arg);
long ks_api_udp_read(void __user *arg);
long ks_api_udp_stop(void);

long ks_api_uxn(void __user *arg);

int  ks_api_init(void);
void ks_api_exit(void);

#endif
