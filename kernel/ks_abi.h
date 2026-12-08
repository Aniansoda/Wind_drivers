/*
 * ks_abi.h —— 从 KS(1) 驱动源码反推出的用户态 ABI
 *
 * KS(1) 的 touch.c / touch_v2.c / udp_capture.c / gyro.c 都 include 了一个
 * 没有随包提供的 "abi.h"。这里按它们实际用到的字段、以及源码里的
 * KS_GYRO_SIZE_CHECK 尺寸断言，把结构体补齐，字段顺序/宽度与内核侧用法一致。
 *
 * 注意：尺寸断言（gyro）是硬约束，改动会编译期报错；
 *       touch/udp 的结构体只在拷贝边界使用，顺序由本文件与用户态共同约定。
 */
#ifndef _KS_ABI_H_
#define _KS_ABI_H_

#include <linux/types.h>
#include <linux/ioctl.h>

/* ============================== touch ============================== */
/* 一次按下/抬起请求（touch.c 的 touch_event / touch_v2.c 的 touch_v2_event） */
struct touch_event_req {
	__s32 slot;		/* 触点槽 0..9            */
	__s32 x;		/* 绝对坐标（像素）        */
	__s32 y;
	__s32 down;		/* 1 = 按下, 0 = 抬起      */
};

/* 拒绝原因（touch.c 的 g_touch_status.last_reject_reason） */
#define TOUCH_REJECT_NONE	0
#define TOUCH_REJECT_INSTALLED	1	/* 已经装过 */
#define TOUCH_REJECT_UID	2	/* 调用者 uid 不对 */
#define TOUCH_REJECT_NAME	3	/* 进程名不匹配 */
#define TOUCH_REJECT_PATH	4	/* 模块路径不匹配 */
#define TOUCH_REJECT_CAPS	5	/* capability 不够 */

#define TOUCH_STATUS_PATH_MAX	96
#define TOUCH_STATUS_COMM_MAX	16

/* touch_get_status() 的快照结构 */
struct touch_status {
	__u8  installed;		/* 已安装（读钩子生效）       */
	__u8  last_reject_reason;	/* 最近一次拒绝原因          */
	__u16 pad0;
	__u32 patched_uid;		/* 打钩子时的调用者 uid      */
	__u64 reject_uid_count;
	__u64 reject_name_count;
	__u64 reject_path_count;
	__u64 reject_caps_count;
	char  patched_path[TOUCH_STATUS_PATH_MAX];
	char  patched_comm[TOUCH_STATUS_COMM_MAX];
	__s32 abs_x_min;
	__s32 abs_x_max;
	__s32 abs_y_min;
	__s32 abs_y_max;
	__u8  has_mt_slot;
	__u8  has_mt_tracking_id;
	__u8  has_btn_touch;
	__u8  pad1[5];
};

/* ============================== gyro =============================== */
/* 三个结构体的尺寸在内核侧有 KS_GYRO_SIZE_CHECK 断言：16 / 16 / 32 */
#define KS_GYRO_ABI_VERSION	1

/* setup：{version, convert_offset, sensor_api, result} = 16B */
struct ks_gyro_setup_req {
	__u32 version;			/* 必须 == KS_GYRO_ABI_VERSION */
	__u32 convert_offset;		/* SensorEvent 里数据的偏移     */
	__u32 sensor_api;		/* 0=AIDL 1=HIDL（由源码推断）  */
	__u32 result;			/* 出参：安装结果              */
};

/* motion：{x, y, enabled, result} = 16B，x/y 是 float 的位模式 */
struct ks_gyro_motion_req {
	__u32 x;			/* float 位模式                */
	__u32 y;			/* float 位模式                */
	__u32 enabled;			/* 0 = 停止注入                */
	__u32 result;			/* 出参                        */
};

/* state：32B（字段宽度按 ks_gyro_get() 里的赋值逐项还原） */
struct ks_gyro_state {
	__u8  registered;		/* uprobe 已注册               */
	__u8  motion_enabled;
	__u16 sensor_api;
	__u32 convert_offset;
	__u32 raw_x_bits;
	__u32 raw_y_bits;
	__u64 captured_events;		/* 命中次数                    */
	__u32 result;			/* 最近一次返回值              */
	__u32 reserved;
};

/* ============================ udp capture ========================== */
#define UDP_CAP_MAX_PAYLOAD	2048
#define UDP_CAP_READ_MAX	32
#define UDP_CAP_RING		256
#define UDP_CAP_F_TRUNC		0x1

struct udp_cap_packet {
	__u32 src_ip;
	__u32 dst_ip;
	__u16 src_port;
	__u16 dst_port;
	__u16 payload_len;
	__u16 flags;			/* UDP_CAP_F_TRUNC */
	__u32 reserved;
	__u8  payload[UDP_CAP_MAX_PAYLOAD];
};

struct udp_cap_init_req {
	__s32 pid;			/* 只抓这个进程的 UDP      */
	__u32 min_payload;		/* 0 = 用默认 16           */
	__u32 max_payload;		/* 0 = 用 UDP_CAP_MAX_PAYLOAD */
	__u32 max_count;		/* 预留（init 不使用）      */
	__u32 captured;			/* 出参：累计抓到的包数     */
	__u32 overflow;			/* 出参：环形缓冲溢出次数   */
	__u32 reserved;
};

struct udp_cap_read_req {
	__u32 max_count;		/* 入参：最多取多少个（<=32） */
	__u32 out_count;		/* 出参：实际取出个数        */
	__u64 buf;			/* 入参：用户态 udp_cap_packet 数组 */
	__u64 captured;			/* 出参：累计抓包数          */
	__u64 overflow;			/* 出参：溢出次数            */
	__u32 reserved;
};

#endif /* _KS_ABI_H_ */
