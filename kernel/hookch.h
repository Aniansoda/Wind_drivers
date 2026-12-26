#ifndef _WIND_HOOKCH_H_
#define _WIND_HOOKCH_H_

#include <linux/types.h>

#define WIND_HOOK_OPT		0x5744u
#define WIND_CHAN_FD		0x5745u
#define WIND_RT_FD_BASE		0x5A0u
#define WIND_RT_FD_LAST		(WIND_RT_FD_BASE + 0xFFu)
#define WIND_RT_FD_PROBE	(WIND_RT_FD_BASE + 0xFFu)

struct wind_ioctl_hdr {
	u32 pid;
	u32 pad;
	u64 a;
	u64 b;
	u64 c;
} __packed;
#define WIND_HOOK_PROBE_OP	0x574E00FFu
#define WIND_CHAN_VER		1u
#define WIND_CHAN_FRAME_LEN	44u
#define WIND_CHAN_MAC_LEN	8u
#define WIND_CHAN_PROBE_OK	0x57434F4Eu

struct wind_chan_frame {
	u32 magic;
	u8  ver;
	u8  flags;
	u16 hdr_len;
	u32 op;
	u32 seq;
	u32 rsv;
	u64 arg;
	u64 ts;
	u8  mac[WIND_CHAN_MAC_LEN];
} __packed;

#define WIND_CHAN_MAGIC 0x31465357u

int  wind_hook_install(void);
void wind_hook_stage(const char *s);
void wind_hook_remove(void);
int  wind_hook_state(void);
const char *wind_hook_engine(void);
void wind_hook_chan_key(const u8 **key, unsigned int *len);

#endif
