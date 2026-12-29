#ifndef GYRO_H
#define GYRO_H

#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#ifndef GYRO_UPROBE_HANDLER_DATA
# if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#  define GYRO_UPROBE_HANDLER_DATA 1
# else
#  define GYRO_UPROBE_HANDLER_DATA 0
# endif
#endif

#ifndef GYRO_UPROBE_NEW_API
# if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#  define GYRO_UPROBE_NEW_API 1
# else
#  define GYRO_UPROBE_NEW_API 0
# endif
#endif

int  gyro_init(void);
void gyro_exit(void);

void gyro_release(void);

long gyro_setup(void __user *arg);
long gyro_motion(void __user *arg);
long gyro_get(void __user *arg);
long gyro_disable(void);
long gyro_cleanup(void);

#endif
