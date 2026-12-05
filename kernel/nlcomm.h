#ifndef _WIND_NLCOMM_H_
#define _WIND_NLCOMM_H_


#include <linux/types.h>

/* 由 entry.c 提供: 与 ioctl 完全相同的分发入口 */
long wind_dispatch_ioctl(unsigned int cmd, unsigned long arg);

int wind_nl_install(void);
void wind_nl_remove(void);
int wind_nl_unit(void); /* 当前使用的 netlink 协议号, 未装为 -1 */

#endif /* _WIND_NLCOMM_H_ */
