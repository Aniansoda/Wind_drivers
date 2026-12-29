#include "lic_core.h"

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

struct sha256_ctx {
	lic_u32 h[8];
	unsigned long long len;
	lic_u8 buf[64];
	lic_u32 used;
};

static const lic_u32 K256[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_block(struct sha256_ctx *c, const lic_u8 *p)
{
	lic_u32 w[64], a, b, d, e, f, g, h, t1, t2, cc;
	int i;
	for (i = 0; i < 16; i++)
		w[i] = ((lic_u32)p[i*4] << 24) | ((lic_u32)p[i*4+1] << 16) |
		       ((lic_u32)p[i*4+2] << 8) | (lic_u32)p[i*4+3];
	for (i = 16; i < 64; i++) {
		lic_u32 s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
		lic_u32 s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	a=c->h[0]; b=c->h[1]; cc=c->h[2]; d=c->h[3];
	e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
	for (i = 0; i < 64; i++) {
		lic_u32 S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
		lic_u32 ch = (e & f) ^ ((~e) & g);
		lic_u32 S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
		lic_u32 mj = (a & b) ^ (a & cc) ^ (b & cc);
		t1 = h + S1 + ch + K256[i] + w[i];
		t2 = S0 + mj;
		h=g; g=f; f=e; e=d + t1; d=cc; cc=b; b=a; a=t1 + t2;
	}
	c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
	c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}

static void sha256_init(struct sha256_ctx *c)
{
	c->h[0]=0x6a09e667; c->h[1]=0xbb67ae85; c->h[2]=0x3c6ef372; c->h[3]=0xa54ff53a;
	c->h[4]=0x510e527f; c->h[5]=0x9b05688c; c->h[6]=0x1f83d9ab; c->h[7]=0x5be0cd19;
	c->len = 0; c->used = 0;
}

static void sha256_update(struct sha256_ctx *c, const lic_u8 *p, unsigned int n)
{
	c->len += n;
	while (n) {
		unsigned int take = 64 - c->used;
		if (take > n) take = n;
		{
			unsigned int i;
			for (i = 0; i < take; i++) c->buf[c->used + i] = p[i];
		}
		c->used += take; p += take; n -= take;
		if (c->used == 64) { sha256_block(c, c->buf); c->used = 0; }
	}
}

static void sha256_final(struct sha256_ctx *c, lic_u8 *out)
{
	unsigned long long bits = c->len * 8;
	lic_u8 pad[72];
	unsigned int padlen, i;
	pad[0] = 0x80;
	padlen = (c->used < 56) ? (56 - c->used) : (120 - c->used);
	for (i = 1; i < padlen; i++) pad[i] = 0;
	sha256_update(c, pad, padlen);
	for (i = 0; i < 8; i++) pad[i] = (lic_u8)(bits >> (56 - i*8));
	sha256_update(c, pad, 8);
	for (i = 0; i < 8; i++) {
		out[i*4]   = (lic_u8)(c->h[i] >> 24);
		out[i*4+1] = (lic_u8)(c->h[i] >> 16);
		out[i*4+2] = (lic_u8)(c->h[i] >> 8);
		out[i*4+3] = (lic_u8)(c->h[i]);
	}
}

static void hmac_sha256(const lic_u8 *key, unsigned int klen,
			const lic_u8 *msg, unsigned int mlen, lic_u8 *out)
{
	lic_u8 k[64], ipad[64], opad[64], inner[32];
	struct sha256_ctx c;
	unsigned int i;
	for (i = 0; i < 64; i++) k[i] = 0;
	if (klen > 64) {
		sha256_init(&c); sha256_update(&c, key, klen); sha256_final(&c, k);
	} else {
		for (i = 0; i < klen; i++) k[i] = key[i];
	}
	for (i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
	sha256_init(&c); sha256_update(&c, ipad, 64);
	sha256_update(&c, msg, mlen); sha256_final(&c, inner);
	sha256_init(&c); sha256_update(&c, opad, 64);
	sha256_update(&c, inner, 32); sha256_final(&c, out);
}

void lic_mac(const lic_u8 *payload, const lic_u8 *secret, unsigned int key_len,
	     lic_u8 *out)
{
	lic_u8 full[32];
	hmac_sha256(secret, key_len, payload, LIC_PAYLOAD_LEN, full);
	{
		unsigned int i;
		for (i = 0; i < LIC_MAC_LEN; i++) out[i] = full[i];
	}
}

static int b64u_decode36(const char *s, lic_u8 *out)
{
	static const char tbl[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	lic_u32 acc = 0;
	int bits = 0, oi = 0, i;
	for (i = 0; i < 48; i++) {
		int v = -1, j;
		for (j = 0; j < 64; j++) if (tbl[j] == s[i]) { v = j; break; }
		if (v < 0) return -1;
		acc = (acc << 6) | (lic_u32)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			if (oi >= 36) return -1;
			out[oi++] = (lic_u8)((acc >> bits) & 0xff);
		}
	}
	return (oi == 36) ? 0 : -1;
}

static lic_u32 be32(const lic_u8 *p)
{
	return ((lic_u32)p[0] << 24) | ((lic_u32)p[1] << 16) |
	       ((lic_u32)p[2] << 8) | (lic_u32)p[3];
}

int lic_verify(const char *tok, unsigned long long now,
	       const lic_u8 *secret, unsigned int key_len,
	       struct lic_info *out)
{
	lic_u8 raw[36], want[LIC_MAC_LEN];
	int i;
	if (!tok || !secret) return LIC_ERR_FORMAT;
	if (tok[0] != 'W' || tok[1] != 'D' || tok[2] != '1' || tok[3] != '-')
		return LIC_ERR_FORMAT;
	for (i = 4; i < LIC_TOKEN_LEN; i++)
		if (tok[i] == '\0') return LIC_ERR_FORMAT;
	if (tok[LIC_TOKEN_LEN] != '\0') return LIC_ERR_FORMAT;
	if (b64u_decode36(tok + 4, raw)) return LIC_ERR_FORMAT;
	if (raw[0] != 'W' || raw[1] != '1' || raw[2] != 1) return LIC_ERR_FORMAT;
	lic_mac(raw, secret, key_len, want);
	for (i = 0; i < LIC_MAC_LEN; i++)
		if (raw[LIC_PAYLOAD_LEN + i] != want[i]) return LIC_ERR_SIG;
	if (out) {
		out->ver       = raw[2];
		out->tier      = raw[3];
		out->key_id    = be32(raw + 4);
		out->issue_ts  = be32(raw + 8);
		out->expire_ts = be32(raw + 12);
		out->hwid_hash = be32(raw + 16);
		out->flags     = raw[20];
	}
	if (now < (unsigned long long)be32(raw + 8))  return LIC_ERR_EARLY;
	if (now >= (unsigned long long)be32(raw + 12)) return LIC_ERR_EXPIRED;
	return LIC_ERR_NONE;
}

int lic_remaining_days(const struct lic_info *li, unsigned long long now)
{
	long long left;
	if (!li) return 0;
	if (now >= (unsigned long long)li->expire_ts) return 0;
	left = (long long)li->expire_ts - (long long)now;
	return (int)((left + 86399) / 86400);
}
