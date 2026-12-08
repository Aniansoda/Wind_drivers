/*
 * ks_api.h —— KS(1) 模块在 wind.ko 里的统一入口
 *
 * KS(1) 原本是独立驱动（自己的 abi.h + ioctl），移植进来后统一挂到 wind 的
 * OPERATIONS 命令号上，由 entry.c 的 dispatch_ioctl() 分发到这里。
 */
#ifndef _KS_API_H_
#define _KS_API_H_

#include <linux/types.h>
#include <linux/uaccess.h>

/* touch.c / touch_v2.c */
long ks_api_touch(void __user *arg);
long ks_api_touch_status(void __user *arg);
long ks_api_touch_v2(void __user *arg);

/* gyro.c（uprobe 版，独立于 wind 自己的 BitTube 方案） */
long ks_api_ksgyro_setup(void __user *arg);
long ks_api_ksgyro_motion(void __user *arg);
long ks_api_ksgyro_get(void __user *arg);
long ks_api_ksgyro_disable(void);

/* udp_capture.c */
long ks_api_udp_init(void __user *arg);
long ks_api_udp_read(void __user *arg);
long ks_api_udp_stop(void);

/* uxn.c */
long ks_api_uxn(void __user *arg);

int  ks_api_init(void);
void ks_api_exit(void);

#endif /* _KS_API_H_ */
