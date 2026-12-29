#ifndef _VINPUT_H_
#define _VINPUT_H_

 

#include <linux/types.h>

int  wind_vinput_init(int requested_slots);
int  wind_vinput_event(int slot, int x, int y, bool touching);
int  wind_vinput_active(void);
void wind_vinput_exit(void);

#endif
