#ifndef _WINCFG_H_
#define _WINCFG_H_
#include <linux/types.h>
int  windcfg_init(void);
void windcfg_exit(void);
void windcfg_bind_pid(pid_t tgid);
bool windcfg_hide_driver_on(void);
bool windcfg_gyro_on(void);
#endif
