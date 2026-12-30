#ifndef _PTEDBG_H_
#define _PTEDBG_H_

 

#include <linux/types.h>
#include <linux/mm_types.h>

#define WIND_PT_MAX	8

enum wind_pt_kind {
	WIND_PT_READ  = 1,
	WIND_PT_WRITE = 2,
	WIND_PT_X     = 4,
};

struct wind_pt_stat {
	int   used;
	int   tgid;
	u64   va;
	u64   len;
	u32   kind;
	u64   hits;
	u64   last_pc;
	u64   last_x0;
};

int  wind_pt_add(pid_t tgid, u64 va, u64 len, u32 kind);
int  wind_pt_del(pid_t tgid, u64 va);
void wind_pt_clear(void);
int  wind_pt_release_tgid(pid_t tgid);    
int  wind_pt_query(struct wind_pt_stat *out, int max);
int  wind_pt_init(void);
int  wind_pt_ensure(void);
void wind_pt_exit(void);

#endif
