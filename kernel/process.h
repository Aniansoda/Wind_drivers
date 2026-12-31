#ifndef _PROCESS_H_
#define _PROCESS_H_
#include <linux/kernel.h>
#include "memory.h"
uintptr_t get_module_base(struct driver_session *sess, char *name);
int hide_file(const char *path);
int hide_process(pid_t pid);
int unhide_all(void);
int wind_hide_reap(void);
int wind_hide_mode_get(void);
#endif
