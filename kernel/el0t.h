#ifndef _WIND_EL0T_H_
#define _WIND_EL0T_H_
#include <linux/types.h>
#include <linux/ptrace.h>
typedef int (*wind_el0t_fn)(struct pt_regs *uregs);
int  wind_el0t_register(const char *owner, wind_el0t_fn fn);
void wind_el0t_unregister(const char *owner);
bool wind_el0t_installed(void);
#endif
