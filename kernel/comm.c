#include <linux/module.h>
#include "comm.h"

/*
 * 诊断缓冲的唯一实体。
 * 之前放在 comm.h 里以 weak 方式定义，任何 TU 包含该头都会产生一份，
 * 链接期靠 weak 合并；而 weak 符号是可抢占的，编译器改用 GOT 相对寻址，
 * 产生 R_AARCH64_ADR_GOT_PAGE / LD64_GOT_LO12_NC 重定位，模块加载器直接拒绝。
 * 现在改为单一定义，访问走普通 ADRP+ADD(PREL)，不再有 GOT 重定位。
 */
char g_wind_diag_cb[192] = "clonebp: uninit";
char g_wind_diag_ph[192] = "pagehook: uninit";
char g_wind_diag_sm[192] = "sharemem: uninit";
