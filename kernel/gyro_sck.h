#ifndef _GYRO_SCK_H_
#define _GYRO_SCK_H_

 

#include <linux/types.h>

struct wind_gyro_cfg {
	int   enable;		 
	int   silence;		 
	s32   sx, sy, sz;	 
	s32   ox, oy, oz;	 
	u32   tgid;		 
};

struct wind_gyro_stat {
	int   on;
	u32   tgid;
	u64   calls;		 
	u64   events;		 
	u64   rewritten;	 
	int   last_err;
};

int  wind_gyro_sck_start(void);
void wind_gyro_sck_stop(void);
void wind_gyro_sck_set_cfg(const struct wind_gyro_cfg *cfg);
void wind_gyro_sck_get_stat(struct wind_gyro_stat *st);

#endif
