#ifndef _WIND_COMPAT_ARM64_H_
#define _WIND_COMPAT_ARM64_H_

 

#include <linux/version.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)

#ifndef ARM_SMCCC_OWNER_VENDOR_HYP
#define ARM_SMCCC_OWNER_VENDOR_HYP 6
#endif
#ifndef SMCCC_CONDUIT_NONE
#define SMCCC_CONDUIT_NONE 0x0
#endif
#ifndef SMCCC_CONDUIT_SMC
#define SMCCC_CONDUIT_SMC 0x1
#endif
#ifndef SMCCC_CONDUIT_HVC
#define SMCCC_CONDUIT_HVC 0x2
#endif

enum arm_smccc_conduit {
	WIND_CONDUIT_NONE = SMCCC_CONDUIT_NONE,
	WIND_CONDUIT_SMC = SMCCC_CONDUIT_SMC,
	WIND_CONDUIT_HVC = SMCCC_CONDUIT_HVC,
};

#endif  

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)

#ifndef uaccess_enable_privileged
static inline void uaccess_enable_privileged(void)
{
	asm volatile("msr pan, #0" ::: "memory");
}
#endif
#ifndef uaccess_disable_privileged
static inline void uaccess_disable_privileged(void)
{
	asm volatile("msr pan, #1" ::: "memory");
}
#endif

#endif  

#ifndef tsb_csync
static inline void tsb_csync(void)
{
	asm volatile("dsb ish" ::: "memory");
}
#endif

#endif
