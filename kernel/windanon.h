#ifndef _WIND_ANON_H_
#define _WIND_ANON_H_

#include <linux/types.h>
#include <linux/ioctl.h>

#include "windipi.h"
#include "ptedbg.h"

/*
 * paradise 风格的通道：
 *   1) 用户态通过 syscall(142 = __NR_reboot, MAGIC1, MAGIC2, 0, &fd)
 *      触发模块注册在 __arm64_sys_reboot 上的 kprobe，模块在调用者进程里
 *      用 anon_inode_getfile 建一个匿名 fd 并 fd_install，把 fd 写回用户指针。
 *   2) 之后所有功能都走 ioctl(fd, cmd, arg)，cmd 采用 paradise 的编码规则
 *      _IOWR(0x57, nr, size)（0x57 = 'W'，paradise 同一魔数）。
 * 不再使用 sys_call_table 劫持，也不保留任何回退通道。
 */

#define WIND_SUPER_MAGIC1	0x7a3b9c4du
#define WIND_SUPER_MAGIC2	0x2f8e1d6bu
#define WIND_SUPER_SYSCALL	142		/* __NR_reboot */

/* ioctl 命令（paradise 编码风格 _IOWR(0x57, nr, size)） */
#define WIND_IOC_MAGIC		0x57
#define WIND_IOC_IPI_SESSION	_IOWR(WIND_IOC_MAGIC, 0x60, struct wind_ipi_req)
#define WIND_IOC_IPI_START	_IOWR(WIND_IOC_MAGIC, 0x61, struct wind_ipi_start_req)
#define WIND_IOC_IPI_STOP	_IO(WIND_IOC_MAGIC, 0x62)
#define WIND_IOC_IPI_STATS	_IOWR(WIND_IOC_MAGIC, 0x63, struct wind_ipi_stats)
#define WIND_IOC_IPI_READ	_IOWR(WIND_IOC_MAGIC, 0x64, struct wind_ipi_fp_regs)
#define WIND_IOC_IPI_WRITE	_IOWR(WIND_IOC_MAGIC, 0x65, struct wind_ipi_fp_regs)
#define WIND_IOC_PT_ADD		_IOWR(WIND_IOC_MAGIC, 0x66, struct wind_pt_req)
#define WIND_IOC_PT_DEL		_IOWR(WIND_IOC_MAGIC, 0x67, struct wind_pt_req)
#define WIND_IOC_PT_CLEAR	_IO(WIND_IOC_MAGIC, 0x68)
#define WIND_IOC_PT_QUERY	_IOWR(WIND_IOC_MAGIC, 0x69, struct wind_pt_stat)

struct wind_ipi_start_req {
	u32 interval_us;
	u32 reserved;
};

struct wind_pt_req {
	s32 tgid;
	u32 kind;
	u64 va;
	u64 len;
} __packed;

/* 通道接口（entry.c 使用与旧通道相同的函数名） */
int  wind_hook_install(void);
void wind_hook_stage(const char *s);
void wind_hook_remove(void);
int  wind_hook_state(void);
const char *wind_hook_engine(void);

#endif
