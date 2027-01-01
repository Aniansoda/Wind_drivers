#ifndef _WIND_ANON_H_
#define _WIND_ANON_H_

#include <linux/types.h>
#include <linux/ioctl.h>


 

#define WIND_SUPER_MAGIC1	0x7a3b9c4du
#define WIND_SUPER_MAGIC2	0x2f8e1d6bu
#define WIND_SUPER_SYSCALL	142		 

 
int  wind_hook_install(void);
void wind_hook_stage(const char *s);
void wind_hook_remove(void);
int  wind_hook_state(void);
const char *wind_hook_engine(void);

#endif
