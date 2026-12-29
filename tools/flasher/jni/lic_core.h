#ifndef _WIND_LIC_CORE_H_
#define _WIND_LIC_CORE_H_

typedef unsigned int   lic_u32;
typedef unsigned char  lic_u8;

#define LIC_MAC_LEN     12
#define LIC_PAYLOAD_LEN 24
#define LIC_TOKEN_LEN   52
#define LIC_ERR_NONE     0
#define LIC_ERR_FORMAT  -1
#define LIC_ERR_SIG     -2
#define LIC_ERR_EARLY   -3
#define LIC_ERR_EXPIRED -4

struct lic_info {
	lic_u32 key_id;
	lic_u32 issue_ts;
	lic_u32 expire_ts;
	lic_u32 hwid_hash;
	lic_u8  tier;
	lic_u8  flags;
	lic_u8  ver;
};

int lic_verify(const char *tok, unsigned long long now,
	       const lic_u8 *secret, unsigned int key_len,
	       struct lic_info *out);

int lic_remaining_days(const struct lic_info *li, unsigned long long now);

void lic_mac(const lic_u8 *payload, const lic_u8 *secret, unsigned int key_len,
	     lic_u8 *out);

#endif
