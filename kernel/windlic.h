#ifndef _WIND_LIC_H_
#define _WIND_LIC_H_

#include <linux/types.h>

int  wind_lic_init(void);
void wind_lic_exit(void);
bool wind_lic_ok(void);
int  wind_lic_tick(void);
void wind_lic_status(char *buf, int len);

#endif
