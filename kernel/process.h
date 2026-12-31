#ifndef _PROCESS_H_
#define _PROCESS_H_
#include <linux/kernel.h>
#include "memory.h"
uintptr_t get_module_base(struct driver_session *sess, char *name);
#endif
