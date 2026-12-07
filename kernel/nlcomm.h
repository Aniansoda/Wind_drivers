#ifndef _WIND_NLCOMM_H_
#define _WIND_NLCOMM_H_
#include <linux/types.h>
long wind_dispatch_ioctl(unsigned int cmd, unsigned long arg);
int wind_nl_install(void);
void wind_nl_remove(void);
int wind_nl_unit(void);
#endif
