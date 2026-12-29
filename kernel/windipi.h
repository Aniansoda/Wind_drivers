#ifndef _WIND_IPI_H_
#define _WIND_IPI_H_
#include <linux/types.h>

/* 与 paradise_api.h 逐字段一致（ABI 由 static_assert 固定） */
struct wind_ipi_regs {
	u64 x[31];	/* 0 */
	u64 sp;		/* 248 */
	u64 pc;		/* 256 */
	u64 pstate;	/* 264 */
	u32 valid;	/* 272 */
	u32 is_user;	/* 276 */
} __packed;		/* 280 */

#define WIND_IPI_FP_SOURCE_MEMORY	0
#define WIND_IPI_FP_SOURCE_HARDWARE	1
#define WIND_IPI_FP_SOURCE_UNSUPPORTED	2
#define WIND_IPI_FP_UNSUPPORTED		WIND_IPI_FP_SOURCE_UNSUPPORTED

struct wind_ipi_fp_regs {
	struct wind_ipi_regs gp;
	u8  q_pad[8];
	u8  q[32][16];
	u32 fpsr;
	u32 fpcr;
	u64 timestamp_ns;
	u32 valid;
	u32 fp_source;
} __packed;

struct wind_ipi_req {
	u32 tid;		/* 目标线程 tid */
	u32 capacity;		/* 采样缓冲容量，0=默认 256 */
} __packed;

struct wind_ipi_stats {
	u64 attempts, valid, not_running, invalid, send_errors;
	u64 coalesced, overwritten;
	u32 tid, running, capacity, buffered;
} __packed;

int  wind_ipi_session_create(u32 tid, u32 capacity);
int  wind_ipi_session_destroy(void);
int  wind_ipi_sampler_start(u32 interval_us);
int  wind_ipi_sampler_stop(void);
int  wind_ipi_stats_get(struct wind_ipi_stats *out);
int  wind_ipi_read_one(struct wind_ipi_fp_regs *out);
int  wind_ipi_read_regs(struct wind_ipi_regs *out);
int  wind_ipi_write_regs(const struct wind_ipi_regs *in);
int  wind_ipi_read_fp(struct wind_ipi_fp_regs *out);
int  wind_ipi_write_fp(const struct wind_ipi_fp_regs *in);
int  wind_ipi_execute_on_task(struct wind_ipi_fp_regs *out);
int  wind_ipi_init(void);
void wind_ipi_exit(void);
#endif