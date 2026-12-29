#ifndef _PAYLOAD_H_
#define _PAYLOAD_H_

#include <stdint.h>

struct wind_payload {
	const char   *family;	/* "" 通用 / "vivo" vivo-iQOO 专用 */
	const char   *kver;
	const char   *vermagic;
	unsigned int  size;	/* 压缩后(加密前)长度 */
	unsigned int  osize;	/* 原始 ko 长度 */
	uint8_t       nonce[12];
	const char   *b64;
};

extern const char *wind_payload_family;
void wind_payload_set_family(const char *fam);

extern const struct wind_payload wind_payloads[];
extern const int wind_payload_cnt;

#endif
