#ifndef _WIND_CHAN_SHARED_USER_H_
#define _WIND_CHAN_SHARED_USER_H_

/*
 * 共享页通道 —— 用户态对接头（对应内核 kernel/chan_shared.c）
 *
 * 用法：
 *   wind_chan_open();                  // mmap 固定地址那一页，设进程名
 *   wind_chan_call(WREQ_VMEM_READ, ...);
 *   wind_chan_close();
 *
 * 前提：进程名必须等于内核参数 chan_comm（默认 "WD"），
 *       请求页必须落在内核参数 chan_page_va（默认 0x2025827000）。
 */

#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#define WIND_CHAN_DEFAULT_VA   0x2025827000ULL
#define WIND_CHAN_DEFAULT_COMM "WD"

enum wind_req_op {
	WREQ_NONE = 0,
	WREQ_VMEM_READ,
	WREQ_VMEM_WRITE,
	WREQ_VMEM_INFO,
	WREQ_TOUCH_DOWN,
	WREQ_TOUCH_MOVE,
	WREQ_TOUCH_UP,
	WREQ_IOCTL_OP,		/* arg0=旧 OP_* 操作码, arg1=参数 */
	WREQ_EXIT,
};

struct wind_vmemrw {
	uint64_t addr;
	uint64_t buf;
	uint64_t size;
};

struct wind_chan_req {
	volatile int kernel;
	volatile int user;
	volatile int op;
	volatile int status;
	int tgid;
	uint32_t rsv;
	struct wind_vmemrw rw;
	uint64_t arg0;
	uint64_t arg1;
} __attribute__((packed));

static struct wind_chan_req *g_wreq;
static void *g_wpage;

static inline int wind_chan_open(const char *comm)
{
	void *want;

	if (g_wreq)
		return 0;
	prctl(PR_SET_NAME, (comm && comm[0]) ? comm : WIND_CHAN_DEFAULT_COMM,
	      0, 0, 0);

	want = mmap((void *)(uintptr_t)WIND_CHAN_DEFAULT_VA, 4096,
		    PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (want == MAP_FAILED) {
		want = mmap((void *)(uintptr_t)WIND_CHAN_DEFAULT_VA, 4096,
			    PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
		if (want == MAP_FAILED)
			return -errno;
	}
	g_wpage = want;
	g_wreq = (struct wind_chan_req *)want;
	memset((void *)g_wreq, 0, sizeof(*g_wreq));
	g_wreq->tgid = getpid();
	return 0;
}

static inline void wind_chan_close(void)
{
	if (!g_wreq)
		return;
	g_wreq->op = WREQ_EXIT;
	__atomic_store_n(&g_wreq->kernel, 1, __ATOMIC_RELEASE);
	usleep(20000);
	g_wreq = NULL;
	if (g_wpage) {
		munmap(g_wpage, 4096);
		g_wpage = NULL;
	}
}

/* 发一个请求并等内核回填 status */
static inline long wind_chan_call(int op, uint64_t arg0, uint64_t arg1)
{
	int wait = 0;

	if (!g_wreq)
		return -ENODEV;

	g_wreq->status = 0x7fffffff;
	g_wreq->arg0 = arg0;
	g_wreq->arg1 = arg1;
	g_wreq->op = op;
	__atomic_store_n(&g_wreq->kernel, 1, __ATOMIC_RELEASE);

	while (!__atomic_load_n(&g_wreq->user, __ATOMIC_ACQUIRE)) {
		if (++wait > 200000) {
			errno = ETIMEDOUT;
			return -1;
		}
	}
	__atomic_store_n(&g_wreq->user, 0, __ATOMIC_RELAXED);
	return (long)g_wreq->status;
}

static inline long wind_chan_read(uint64_t addr, void *buf, uint64_t size)
{
	if (!g_wreq)
		return -ENODEV;
	g_wreq->rw.addr = addr;
	g_wreq->rw.buf = (uint64_t)(uintptr_t)buf;
	g_wreq->rw.size = size;
	return wind_chan_call(WREQ_VMEM_READ, 0, 0);
}

static inline long wind_chan_write(uint64_t addr, const void *buf, uint64_t size)
{
	if (!g_wreq)
		return -ENODEV;
	g_wreq->rw.addr = addr;
	g_wreq->rw.buf = (uint64_t)(uintptr_t)buf;
	g_wreq->rw.size = size;
	return wind_chan_call(WREQ_VMEM_WRITE, 0, 0);
}

#endif
