#ifndef _KS_ABI_H_
#define _KS_ABI_H_

#include <linux/types.h>
#include <linux/ioctl.h>

struct touch_event_req {
	__s32 slot;
	__s32 x;
	__s32 y;
	__s32 down;
};

#define TOUCH_STATUS_PATH_MAX	96
#define TOUCH_STATUS_COMM_MAX	16

struct touch_status {
	__u8  installed;
	__u8  last_reject_reason;
	__u16 pad0;
	__u32 patched_uid;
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

#define KS_GYRO_ABI_VERSION	1

#define KS_GYRO_SENSOR_TYPE_GYRO	4

#define KS_GYRO_API_AIDL	0
#define KS_GYRO_API_HIDL	1

struct ks_gyro_setup_req {
	__u32 version;
	__u32 convert_offset;
	__u32 sensor_api;
	__u32 result;
};

struct ks_gyro_motion_req {
	__u32 x;
	__u32 y;
	__u32 enabled;
	__u32 result;
};

struct ks_gyro_state {
	__u8  registered;
	__u8  motion_enabled;
	__u16 sensor_api;
	__u32 convert_offset;
	__u32 raw_x_bits;
	__u32 raw_y_bits;
	__u64 captured_events;
	__u32 result;
	__u32 reserved;
};

#ifndef UDP_CAP_MAX_PAYLOAD
#define UDP_CAP_MAX_PAYLOAD	2048
#endif
#ifndef UDP_CAP_READ_MAX
#define UDP_CAP_READ_MAX	32
#endif
#ifndef UDP_CAP_RING
#define UDP_CAP_RING		256
#endif
#ifndef UDP_CAP_F_TRUNC
#define UDP_CAP_F_TRUNC		0x1
#endif

struct udp_cap_packet {
	__u32 src_ip;
	__u32 dst_ip;
	__u16 src_port;
	__u16 dst_port;
	__u16 payload_len;
	__u16 flags;
	__u32 sock_uid;
	__u64 seq;
	__u64 ts_ns;
	__u32 reserved;
	__u8  payload[UDP_CAP_MAX_PAYLOAD];
};

struct udp_cap_init_req {
	__s32 pid;
	__u32 min_payload;
	__u32 max_payload;
	__u32 max_count;
	__u32 captured;
	__u32 overflow;
	__u32 reserved;
};

struct udp_cap_read_req {
	__u32 max_count;
	__u32 out_count;
	__u64 buf;
	__u64 captured;
	__u64 overflow;
	__u32 reserved;
};

#endif
