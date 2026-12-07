#ifndef _GYRO_H_
#define _GYRO_H_
#include <linux/kernel.h>
#include <linux/types.h>
#define GYRO_LIBSENSOR_PATH   "/system/lib64/libsensor.so"
#define GYRO_LIBSENSOR_NAME   "libsensor.so"
#define GYRO_SENDOBJECTS_SYM  "_ZN7android7BitTube11sendObjectsERKNS_2spIS0_EEPKvmm"
extern bool g_wind_gyro_enable;
int  gyro_install(pid_t pid);
void gyro_remove(void);
void gyro_set_velocity(u32 rx, u32 ry, u32 rz);
void gyro_set_enabled(bool enabled);
int  gyro_sock_install(pid_t system_server_tgid);
void gyro_sock_remove(void);
void gyro_sock_set(u32 x_bits, u32 y_bits);
void gyro_sock_set_enabled(bool enabled);
bool gyro_sock_active(void);
bool gyro_holds_breakpoints(void);
void gyro_sock_dump(void);
void gyro_sock_stats(long long *msgs, long long *rewrites);
int  gyro_stop(void);
int  gyro_resume(void);
#endif
