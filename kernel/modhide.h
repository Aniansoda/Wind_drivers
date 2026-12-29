#ifndef _WIND_MODHIDE_H_
#define _WIND_MODHIDE_H_
#define WIND_MODHIDE_OFF    0
#define WIND_MODHIDE_LIST   1
#define WIND_MODHIDE_FULL   2
int  wind_modhide_init(void);
int  wind_modhide_restore(void);
int  wind_modhide_try_restore(void);   /* kprobe/原子上下文：拿不到锁返回 -EBUSY */
int  wind_modhide_list_hidden(void);   /* 1 = 仍在 modules 链表之外 */
int  wind_modhide_state(void);
void wind_modhide_exit(void);
#endif
