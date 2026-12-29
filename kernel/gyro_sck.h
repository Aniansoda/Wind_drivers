#ifndef _GYRO_SCK_H_
#define _GYRO_SCK_H_

/*
 * 陀螺仪侧信道对抗（移植自 paradise 的 paradise_gyro.c 机制）
 *
 * 思路：不动传感器驱动、不动 sysfs、不动 /dev 节点，
 *      而是在 system_server 里那条 AF_UNIX SOCK_SEQPACKET
 *      （sensorservice <-> sensors HAL）的 sendmsg 上做数据改写。
 *
 * 为什么这样能过侧信道检测：
 *   - 驱动/sysfs/内核态看到的仍是真实值，驱动层一致性检查全过
 *   - sensorservice 及其下游（SensorManager、融合算法、游戏）拿到的
 *     都是改写后的值，彼此自洽，不会出现「A 处真、B 处假」的矛盾
 *
 * 实现要点（与 paradise 一致）：
 *   kprobe unix_seqpacket_sendmsg 的 pre_handler 里
 *     1) _copy_from_iter 把待发数据抓到内核缓冲
 *     2) 按 ASensorEvent(104B) 步进扫描，改陀螺仪三项
 *     3) iov_iter_kvec 把 msg->msg_iter 换成指向新缓冲的 kvec
 *   失败时 iov_iter_revert 回滚，保证不破坏原数据流
 */

#include <linux/types.h>

struct wind_gyro_cfg {
	int   enable;		/* 1=启用改写 */
	int   silence;		/* 1=把陀螺仪数值清零 */
	s32   sx, sy, sz;	/* 缩放，单位 1/1000（1000=原值） */
	s32   ox, oy, oz;	/* 偏移，单位 1/1000 度/秒 */
	u32   tgid;		/* 只处理该进程（0=自动找 system_server） */
};

struct wind_gyro_stat {
	int   on;
	u32   tgid;
	u64   calls;		/* sendmsg 次数 */
	u64   events;		/* 扫到的 ASensorEvent 总数 */
	u64   rewritten;	/* 被改写的陀螺仪事件数 */
	int   last_err;
};

int  wind_gyro_sck_start(void);
void wind_gyro_sck_stop(void);
void wind_gyro_sck_set_cfg(const struct wind_gyro_cfg *cfg);
void wind_gyro_sck_get_stat(struct wind_gyro_stat *st);

#endif
