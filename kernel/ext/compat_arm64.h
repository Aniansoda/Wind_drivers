#ifndef _WIND_COMPAT_ARM64_H_
#define _WIND_COMPAT_ARM64_H_

/*
 * 移植来的 arm64_reg.h / arm64_emulate 依赖一些新内核才有的定义。
 * 版本阈值按实测确定：
 *   - arm_smccc_conduit / SMCCC_CONDUIT_* / ARM_SMCCC_OWNER_VENDOR_HYP
 *     在 5.4 的 arm-smccc.h 里已存在，4.19 没有 → 只在 < 5.0 补
 *   - uaccess_enable_privileged / uaccess_disable_privileged
 *     5.10 才有，4.19 与 5.4 都缺 → < 5.10 补
 *   - tsb_csync 在部分内核里是宏 → 用 #ifndef 宏守卫
 */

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

#endif /* < 5.0 */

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

#endif /* < 5.10 */

#ifndef tsb_csync
static inline void tsb_csync(void)
{
	asm volatile("dsb ish" ::: "memory");
}
#endif

#endif
