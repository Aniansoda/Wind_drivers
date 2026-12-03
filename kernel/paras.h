#ifndef _WIND_PARAS_H_
#define _WIND_PARAS_H_

#include <linux/types.h>

/* 寄生通讯 */
int  paras_init(const char *host);   /* "off" / "zygote" / "netd" / "both" */
void paras_exit(void);
int  paras_host_id(void);
const char *paras_host_name(void);
void paras_stats(u64 *reqs, u64 *bad);
int  paras_hooks(void);
void paras_forget_task(struct task_struct *t);

#endif
