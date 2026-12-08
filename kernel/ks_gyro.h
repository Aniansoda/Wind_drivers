#ifndef KS_GYRO_H
#define KS_GYRO_H

#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#ifndef KS_GYRO_UPROBE_HANDLER_DATA
# if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#  define KS_GYRO_UPROBE_HANDLER_DATA 1
# else
#  define KS_GYRO_UPROBE_HANDLER_DATA 0
# endif
#endif

#ifndef KS_GYRO_UPROBE_NEW_API
# if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#  define KS_GYRO_UPROBE_NEW_API 1
# else
#  define KS_GYRO_UPROBE_NEW_API 0
# endif
#endif

int  ks_gyro_init(void);
void ks_gyro_exit(void);

void ks_gyro_release(void);

long ks_gyro_setup(void __user *arg);
long ks_gyro_motion(void __user *arg);
long ks_gyro_get(void __user *arg);
long ks_gyro_disable(void);
long ks_gyro_cleanup(void);

#endif
