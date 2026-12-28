#ifndef WIND_DRIVER_USER_H
#define WIND_DRIVER_USER_H

/*
 * 用户态对接头 —— paradise 风格通道（无旧协议残留）
 *
 * 通道建立：
 *   fd = wind_channel_open();
 *   内部是 syscall(142, 0x7a3b9c4d, 0x2f8e1d6b, 0, &fd)
 *   内核在 __arm64_sys_reboot 的 kprobe 里识别两个魔数，
 *   给调用者进程装一个匿名 inode fd，并把 fd 写回 &fd。
 *
 * 之后所有功能都是 ioctl(fd, cmd, arg)，
 *   cmd 编码与 paradise 一致：_IOWR(0x57, nr, size)。
 *
 * 只暴露两个功能族：IPI（0x60..0x65）与双页表断点（0x66..0x69）。
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- supercall ---- */
#define WIND_SUPER_MAGIC1	0x7a3b9c4du
#define WIND_SUPER_MAGIC2	0x2f8e1d6bu
#define WIND_SUPER_SYSCALL	142

/* ---- IPI 结构（与 kernel/windipi.h 逐字段一致） ---- */
struct wind_ipi_regs {          /* 280 */
	uint64_t x[31];         /*   0 */
	uint64_t sp;            /* 248 */
	uint64_t pc;            /* 256 */
	uint64_t pstate;        /* 264 */
	uint32_t valid;         /* 272 */
	uint32_t is_user;       /* 276 */
};

struct wind_ipi_fp_regs {
	struct wind_ipi_regs gp;
	uint8_t  q_pad[8];
	uint8_t  q[32][16];
	uint32_t fpsr;
	uint32_t fpcr;
	uint64_t timestamp_ns;
	uint32_t valid;
	uint32_t fp_source;     /* 0=memory 1=hardware 2=unsupported */
};

struct wind_ipi_stats {
	uint64_t attempts, valid, not_running, invalid, send_errors;
	uint64_t coalesced, overwritten;
	uint32_t tid, running, capacity, buffered;
};

struct wind_ipi_req {
	uint32_t tid;
	uint32_t capacity;
};

struct wind_ipi_start_req {
	uint32_t interval_us;
	uint32_t reserved;
};

/* ---- 双页表断点结构（与 kernel/ptedbg.h 一致） ---- */
struct wind_pt_req {            /* 24 */
	int32_t  tgid;
	uint32_t kind;          /* 1=读 2=写 4=执行 */
	uint64_t va;
	uint64_t len;
} __attribute__((packed));

struct wind_pt_stat {           /* 56 */
	int32_t  used;
	int32_t  tgid;
	uint64_t va;
	uint64_t len;
	uint32_t kind;
	uint64_t hits;
	uint64_t last_pc;
	uint64_t last_x0;
};

/* ---- ioctl 命令（paradise 编码：_IOWR(0x57, nr, size)） ---- */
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

/* ---- 通道打开 ---- */
static inline int wind_channel_open(void)
{
	int fd = -1;
	long r = syscall(WIND_SUPER_SYSCALL, WIND_SUPER_MAGIC1,
			 WIND_SUPER_MAGIC2, 0, &fd);

	if (r < 0 || fd < 0)
		return -1;
	return fd;
}

/* ---- IPI ---- */
static inline int wind_ipi_session(int fd, uint32_t tid, uint32_t capacity)
{
	struct wind_ipi_req q = { tid, capacity };

	return ioctl(fd, WIND_IOC_IPI_SESSION, &q);
}

static inline int wind_ipi_start(int fd, uint32_t interval_us)
{
	struct wind_ipi_start_req q = { interval_us, 0 };

	return ioctl(fd, WIND_IOC_IPI_START, &q);
}

static inline int wind_ipi_stop(int fd)
{
	return ioctl(fd, WIND_IOC_IPI_STOP, 0);
}

static inline int wind_ipi_stats(int fd, struct wind_ipi_stats *out)
{
	return ioctl(fd, WIND_IOC_IPI_STATS, out);
}

static inline int wind_ipi_read(int fd, struct wind_ipi_fp_regs *out)
{
	return ioctl(fd, WIND_IOC_IPI_READ, out);
}

static inline int wind_ipi_write(int fd, struct wind_ipi_fp_regs *in)
{
	return ioctl(fd, WIND_IOC_IPI_WRITE, in);
}

/* ---- 双页表断点 ---- */
static inline int wind_pt_add(int fd, int32_t tgid, uint64_t va,
			      uint64_t len, uint32_t kind)
{
	struct wind_pt_req q;

	memset(&q, 0, sizeof(q));
	q.tgid = tgid;
	q.kind = kind;
	q.va = va;
	q.len = len;
	return ioctl(fd, WIND_IOC_PT_ADD, &q);
}

static inline int wind_pt_del(int fd, int32_t tgid, uint64_t va)
{
	struct wind_pt_req q;

	memset(&q, 0, sizeof(q));
	q.tgid = tgid;
	q.va = va;
	return ioctl(fd, WIND_IOC_PT_DEL, &q);
}

static inline int wind_pt_clear(int fd)
{
	return ioctl(fd, WIND_IOC_PT_CLEAR, 0);
}

static inline int wind_pt_query(int fd, struct wind_pt_stat *out, int max)
{
	if (!out || max <= 0)
		return -1;
	return ioctl(fd, WIND_IOC_PT_QUERY, out);
}

#ifdef __cplusplus
}
#endif

#endif /* WIND_DRIVER_USER_H */
