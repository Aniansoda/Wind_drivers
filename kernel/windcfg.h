#ifndef _WIND_WINDCFG_H_
#define _WIND_WINDCFG_H_
#include <linux/types.h>
void windcfg_bind_pid(pid_t tgid);
int windcfg_init(void);
void windcfg_exit(void);
#endif
