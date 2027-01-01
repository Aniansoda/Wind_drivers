#ifndef _RESOLVE_H_
#define _RESOLVE_H_

 

#include <linux/types.h>
#include <linux/sched.h>
#include <linux/mm_types.h>

unsigned long wind_resolve_sym(const char *name);
unsigned long wind_kallsyms_file_lookup(const char *name);
unsigned long wind_resolve_sym_each(const char *const *names, int n);

 
int wind_module_base_by_name(const char *name, unsigned long *base,
			     unsigned long *size);

 
struct mm_struct *wind_get_mm_by_tgid(pid_t tgid, struct task_struct **task_out);
void wind_put_task(struct task_struct *t);

#endif
