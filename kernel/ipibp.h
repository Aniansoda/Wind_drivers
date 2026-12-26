#ifndef _WIND_IPIBP_H_
#define _WIND_IPIBP_H_

#include <linux/types.h>

#define IPIBP_MAX_POINTS	16
#define IPIBP_IDX_BVR		0
#define IPIBP_IDX_BCR		16

#define IPIBP_ACT_SET		0
#define IPIBP_ACT_ENABLE	1
#define IPIBP_ACT_DISABLE	2
#define IPIBP_ACT_CLEAR		3
#define IPIBP_ACT_QUERY		4

#define IPIBP_BCR_E		(1u << 0)
#define IPIBP_BCR_PMC		(0x2u << 1)

struct ipibp_req {
	u32 action;
	u32 slot;
	u64 addr;
	u32 ctl;
	u32 rsv;
};

struct ipibp_stat {
	u32 cnt;
	u32 online;
	u64 hits[IPIBP_MAX_POINTS];
	u64 pc[IPIBP_MAX_POINTS];
	u32 enable[IPIBP_MAX_POINTS];
	u32 rsv;
};

int  ipibp_init(void);
void ipibp_exit(void);
long ipibp_control(void __user *uarg);

#endif
