// SPDX-License-Identifier: GPL-2.0
/*
 * windrpc.c — Wind_driver 局域网远程调用层 (双机协同)
 *
 * 目标设备 (跑游戏 + wind.ko, root):
 *     wndr serve <port> <keyhex>
 *     监听 TCP, 用 ChaCha20-Poly1305 (RFC 8439) 认证加密, 把远程请求
 *     翻译成本地 netlink 调用转发给驱动 (AF_NETLINK unit 29)。
 *
 * 协同设备 (局域网内任意机器):
 *     wndr call <host> <port> <keyhex> <cmd> [args...]
 *
 * 预共享密钥 PSK = 32 字节, 命令行传 64 个十六进制字符。
 * AEAD 自带认证: 拿错密钥的端发出的包会被 poly1305 校验拒绝。
 *
 * 编译 (aarch64):
 *     aarch64-linux-gnu-gcc-13 -O2 -static -o wndr windrpc.c
 *  或动态链接:
 *     aarch64-linux-gnu-gcc-13 -O2 -o wndr windrpc.c
 *
 * 协议 (TCP, 每帧 = [u32 LE 长度][密文||16字节tag]):
 *   请求明文 = [u32 seq][u32 op][payload...]
 *   响应明文 = [u32 seq][i64 result][u32 out_len][out bytes]
 *   nonce(12B) = [u64 大端计数][u32 方向], 方向 0=请求 1=响应, 计数从 1 起。
 */

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>

#include <sys/socket.h>
#include <sys/types.h>
#include <sys/poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <linux/netlink.h>

/* ============================================================
 * 一、ChaCha20-Poly1305 AEAD (RFC 8439)
 * poly1305 部分采用 Andrew Moon 的 public-domain donna 实现。
 * ============================================================ */

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;
typedef int32_t  i32;
typedef uint16_t u16;

/* ---- 小端读写 ---- */
static u32 ld32(const u8 *p){ return (u32)p[0] | ((u32)p[1]<<8) | ((u32)p[2]<<16) | ((u32)p[3]<<24); }
static void st32(u8 *p, u32 v){ p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static u64 ld64(const u8 *p){ return (u64)ld32(p) | ((u64)ld32(p+4)<<32); }
static void st64(u8 *p, u64 v){ st32(p,(u32)v); st32(p+4,(u32)(v>>32)); }

#define ROTL32(x,n) (((x)<<(n)) | ((x)>>(32-(n))))

static void chacha20_block(const u8 key[32], u32 counter, const u8 nonce[12], u8 out[64])
{
	u32 s[16], x[16];
	const u32 c[4] = { 0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u };
	int i;

	for (i = 0; i < 4; i++)  s[i] = c[i];
	for (i = 0; i < 8; i++)  s[4+i] = ld32(key + 4*i);
	s[12] = counter;
	for (i = 0; i < 3; i++)  s[13+i] = ld32(nonce + 4*i);
	memcpy(x, s, sizeof(s));

#define QR(a,b,c,d) \
	do { \
		x[a] += x[b]; x[d] = ROTL32(x[d] ^ x[a], 16); \
		x[c] += x[d]; x[b] = ROTL32(x[b] ^ x[c], 12); \
		x[a] += x[b]; x[d] = ROTL32(x[d] ^ x[a], 8);  \
		x[c] += x[d]; x[b] = ROTL32(x[b] ^ x[c], 7);  \
	} while (0)

	for (i = 0; i < 10; i++) {
		QR(0,4,8,12);  QR(1,5,9,13);  QR(2,6,10,14); QR(3,7,11,15);
		QR(0,5,10,15); QR(1,6,11,12); QR(2,7,8,13);  QR(3,4,9,14);
	}
#undef QR

	for (i = 0; i < 16; i++)
		st32(out + 4*i, x[i] + s[i]);
}

static void chacha20_xor(const u8 key[32], u32 counter, const u8 nonce[12],
			 const u8 *in, u8 *out, size_t len)
{
	u8 block[64];
	size_t i;

	for (i = 0; i < len; i++) {
		if ((i & 63) == 0) {
			chacha20_block(key, counter + (u32)(i >> 6), nonce, block);
		}
		out[i] = in[i] ^ block[i & 63];
	}
}

/* ---- Poly1305 (donna-32, public domain) ---- */
typedef struct {
	u32 r[5];
	u32 h[5];
	u32 pad[4];
	size_t leftover;
	u8 buffer[16];
	u8 final;
} poly1305_ctx;

static void poly1305_blocks(poly1305_ctx *ctx, const u8 *m, size_t bytes)
{
	const u32 hibit = (ctx->final) ? 0 : (1u << 24);
	u32 r0,r1,r2,r3,r4, s1,s2,s3,s4, h0,h1,h2,h3,h4;
	u64 d0,d1,d2,d3,d4;
	u32 c;

	r0 = ctx->r[0]; r1 = ctx->r[1]; r2 = ctx->r[2];
	r3 = ctx->r[3]; r4 = ctx->r[4];
	s1 = r1 * 5; s2 = r2 * 5; s3 = r3 * 5; s4 = r4 * 5;
	h0 = ctx->h[0]; h1 = ctx->h[1]; h2 = ctx->h[2];
	h3 = ctx->h[3]; h4 = ctx->h[4];

	while (bytes >= 16) {
		h0 += (ld32(m+0)) & 0x3ffffff;
		h1 += (ld32(m+3) >> 2) & 0x3ffffff;
		h2 += (ld32(m+6) >> 4) & 0x3ffffff;
		h3 += (ld32(m+9) >> 6) & 0x3ffffff;
		h4 += (ld32(m+12) >> 8) | hibit;

		d0 = (u64)h0*r0 + (u64)h1*s4 + (u64)h2*s3 + (u64)h3*s2 + (u64)h4*s1;
		d1 = (u64)h0*r1 + (u64)h1*r0 + (u64)h2*s4 + (u64)h3*s3 + (u64)h4*s2;
		d2 = (u64)h0*r2 + (u64)h1*r1 + (u64)h2*r0 + (u64)h3*s4 + (u64)h4*s3;
		d3 = (u64)h0*r3 + (u64)h1*r2 + (u64)h2*r1 + (u64)h3*r0 + (u64)h4*s4;
		d4 = (u64)h0*r4 + (u64)h1*r3 + (u64)h2*r2 + (u64)h3*r1 + (u64)h4*r0;

		c = (u32)(d0 >> 26); h0 = (u32)d0 & 0x3ffffff;
		d1 += c;             c = (u32)(d1 >> 26); h1 = (u32)d1 & 0x3ffffff;
		d2 += c;             c = (u32)(d2 >> 26); h2 = (u32)d2 & 0x3ffffff;
		d3 += c;             c = (u32)(d3 >> 26); h3 = (u32)d3 & 0x3ffffff;
		d4 += c;             c = (u32)(d4 >> 26); h4 = (u32)d4 & 0x3ffffff;
		h0 += c * 5;         c = h0 >> 26;        h0 &= 0x3ffffff;
		h1 += c;

		m += 16;
		bytes -= 16;
	}

	ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2;
	ctx->h[3] = h3; ctx->h[4] = h4;
}

static void poly1305_init(poly1305_ctx *ctx, const u8 key[32])
{
	ctx->r[0] = (ld32(key+0))     & 0x3ffffff;
	ctx->r[1] = (ld32(key+3)>>2)  & 0x3ffff03;
	ctx->r[2] = (ld32(key+6)>>4)  & 0x3ffc0ff;
	ctx->r[3] = (ld32(key+9)>>6)  & 0x3f03fff;
	ctx->r[4] = (ld32(key+12)>>8) & 0x00fffff;

	ctx->h[0] = ctx->h[1] = ctx->h[2] = ctx->h[3] = ctx->h[4] = 0;
	ctx->pad[0] = ld32(key+16);
	ctx->pad[1] = ld32(key+20);
	ctx->pad[2] = ld32(key+24);
	ctx->pad[3] = ld32(key+28);
	ctx->leftover = 0;
	ctx->final = 0;
}

static void poly1305_update(poly1305_ctx *ctx, const u8 *m, size_t bytes)
{
	size_t want;

	if (ctx->leftover) {
		want = 16 - ctx->leftover;
		if (want > bytes) want = bytes;
		memcpy(ctx->buffer + ctx->leftover, m, want);
		ctx->leftover += want;
		bytes -= want; m += want;
		if (ctx->leftover < 16) return;
		poly1305_blocks(ctx, ctx->buffer, 16);
		ctx->leftover = 0;
	}
	if (bytes >= 16) {
		want = bytes & ~(size_t)15;
		poly1305_blocks(ctx, m, want);
		m += want; bytes -= want;
	}
	if (bytes) {
		memcpy(ctx->buffer, m, bytes);
		ctx->leftover = bytes;
	}
}

static void poly1305_finish(poly1305_ctx *ctx, u8 mac[16])
{
	u32 h0,h1,h2,h3,h4,c;
	u32 g0,g1,g2,g3,g4;
	u64 f;
	u32 mask;
	u32 i;

	if (ctx->leftover) {
		ctx->buffer[ctx->leftover] = 1;
		for (i = ctx->leftover + 1; i < 16; i++) ctx->buffer[i] = 0;
		ctx->final = 1;
		poly1305_blocks(ctx, ctx->buffer, 16);
	}

	h0 = ctx->h[0]; h1 = ctx->h[1]; h2 = ctx->h[2];
	h3 = ctx->h[3]; h4 = ctx->h[4];

	c = h1 >> 26; h1 &= 0x3ffffff;
	h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
	h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
	h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
	h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
	h1 += c;

	g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
	g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
	g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
	g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
	g4 = h4 + c - (1u << 26);

	mask = (g4 >> 31) - 1;
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	h0 |= h1 << 26; h1 = (h1 >> 6) | (h2 << 20);
	h2 = (h2 >> 12) | (h3 << 14); h3 = (h3 >> 18) | (h4 << 8);

	f = (u64)h0 + ctx->pad[0]; h0 = (u32)f;
	f = (u64)h1 + ctx->pad[1] + (f >> 32); h1 = (u32)f;
	f = (u64)h2 + ctx->pad[2] + (f >> 32); h2 = (u32)f;
	f = (u64)h3 + ctx->pad[3] + (f >> 32); h3 = (u32)f;

	st32(mac+0,  h0);
	st32(mac+4,  h1);
	st32(mac+8,  h2);
	st32(mac+12, h3);
}

static void poly1305_mac(const u8 key[32], const u8 *msg, size_t len, u8 mac[16])
{
	poly1305_ctx ctx;
	poly1305_init(&ctx, key);
	poly1305_update(&ctx, msg, len);
	poly1305_finish(&ctx, mac);
}

/* ---- ChaCha20-Poly1305 AEAD ---- */
static void aead_encrypt(const u8 key[32], const u8 nonce[12],
			 const u8 *aad, size_t aad_len,
			 const u8 *plain, size_t plain_len,
			 u8 *cipher, u8 tag[16])
{
	u8 poly_key[64];
	u8 *macbuf;
	size_t maclen = aad_len + 16 + plain_len + 16 + 8 + 8;
	size_t i;

	chacha20_block(key, 0, nonce, poly_key);

	chacha20_xor(key, 1, nonce, plain, cipher, plain_len);

	macbuf = calloc(1, maclen + 16);
	i = 0;
	if (aad && aad_len) { memcpy(macbuf + i, aad, aad_len); i += aad_len; }
	while (i & 15) macbuf[i++] = 0;
	memcpy(macbuf + i, cipher, plain_len); i += plain_len;
	while (i & 15) macbuf[i++] = 0;
	st64(macbuf + i, (u64)aad_len); i += 8;
	st64(macbuf + i, (u64)plain_len); i += 8;

	poly1305_mac(poly_key, macbuf, i, tag);
	free(macbuf);
}

static bool aead_decrypt(const u8 key[32], const u8 nonce[12],
			 const u8 *aad, size_t aad_len,
			 const u8 *cipher, size_t cipher_len,
			 const u8 tag[16], u8 *plain)
{
	u8 poly_key[64];
	u8 calc[16];
	u8 *macbuf;
	size_t maclen = aad_len + 16 + cipher_len + 16 + 8 + 8;
	size_t i;

	chacha20_block(key, 0, nonce, poly_key);

	macbuf = calloc(1, maclen + 16);
	i = 0;
	if (aad && aad_len) { memcpy(macbuf + i, aad, aad_len); i += aad_len; }
	while (i & 15) macbuf[i++] = 0;
	memcpy(macbuf + i, cipher, cipher_len); i += cipher_len;
	while (i & 15) macbuf[i++] = 0;
	st64(macbuf + i, (u64)aad_len); i += 8;
	st64(macbuf + i, (u64)cipher_len); i += 8;

	poly1305_mac(poly_key, macbuf, i, calc);
	free(macbuf);

	if (memcmp(calc, tag, 16) != 0)
		return false;

	chacha20_xor(key, 1, nonce, cipher, plain, cipher_len);
	return true;
}

/* ============================================================
 * 二、驱动操作码与结构 (与 kernel/comm.h 对齐)
 * ============================================================ */

#define WIND_OP_BASE 0x574E0000u
#define OP_HELLO          0u               /* 远程握手, 非驱动 op */
#define OP_BIND           (WIND_OP_BASE + 0x01)
#define OP_UNBIND         (WIND_OP_BASE + 0x02)
#define OP_READ_MEM       (WIND_OP_BASE + 0x03)
#define OP_WRITE_MEM      (WIND_OP_BASE + 0x04)
#define OP_READ_BATCH     (WIND_OP_BASE + 0x05)
#define OP_WRITE_BATCH    (WIND_OP_BASE + 0x06)
#define OP_SET_MODE       (WIND_OP_BASE + 0x07)
#define OP_MODULE_BASE    (WIND_OP_BASE + 0x08)
#define OP_GYRO_SET       (WIND_OP_BASE + 0x12)
#define OP_GYRO_ENABLE    (WIND_OP_BASE + 0x13)
#define OP_GYRO_STOP      (WIND_OP_BASE + 0x2C)
#define OP_GYRO_RESUME    (WIND_OP_BASE + 0x2D)
#define OP_STATS          (WIND_OP_BASE + 0x33)
#define OP_CLONEBP_SET    (WIND_OP_BASE + 0x40)
#define OP_CLONEBP_REMOVE (WIND_OP_BASE + 0x41)
#define OP_CLONEBP_GET_CONFIG (WIND_OP_BASE + 0x42)
#define OP_PAGE_HOOK      (WIND_OP_BASE + 0x57)
#define OP_HOOK_VIEW      (WIND_OP_BASE + 0x58)
#define OP_PAGEHOOK_STAT  (WIND_OP_BASE + 0x59)

#define WIND_NL_MAGIC 0x574E4C31u
#define NL_UNIT 29

#define PAGE_HOOK_REMOVE   0U
#define PAGE_HOOK_INSTALL  1U
#define PAGE_HOOK_VIEW_DATA 0U
#define PAGE_HOOK_PATCH_MAX 256U
#define PAGEHOOK_STAT_MAX_PAGES 16
#define BATCH_MAX 64
#define MAX_PAYLOAD (1u << 20)
#define MAX_OUT     (1u << 20)

typedef struct { i32 pid; u64 addr; void *buffer; size_t size; } COPY_MEMORY;
typedef struct { u64 addr; size_t size; void *buffer; } BATCH_ITEM;
typedef struct { u32 count; u32 reserved; } BATCH_HEAD;
typedef struct { i32 pid; char *name; u64 base; } MODULE_BASE;
typedef struct { u32 mode; } MODE_REQUEST;
typedef struct { u32 rx, ry, rz; } GYRO_REQUEST;
typedef struct { i32 pid; u32 action; u64 address; u64 patch_buffer; u32 patch_size; u32 flags; } PAGE_HOOK_REQUEST;
typedef struct { i32 pid; u32 view; u64 address; } HOOK_VIEW_REQUEST;

typedef struct { u64 va; u32 state; u32 pad; u64 ifault; u64 dfault; } PAGEHOOK_PAGE_INFO;
typedef struct {
	u32 page_cnt; u32 page_cnt_used;
	u64 ifault; u64 dfault; u64 switch_cnt; u64 view_orig;
	PAGEHOOK_PAGE_INFO pages[PAGEHOOK_STAT_MAX_PAGES];
} PAGEHOOK_STAT;

/* 驱动 stats 结构 (memory.c OP_STATS 输出), 保守按 256 字节原始回传 */
#define STATS_RAW_MAX 256

/* ============================================================
 * 三、netlink 客户端 (转发给本地驱动)
 * ============================================================ */

typedef struct { u32 magic; u32 op; u64 arg; i64 result; } WIND_NL_MSG;

static int nl_fd = -1;
static u32 nl_seq;

static int nl_open(int unit)
{
	struct sockaddr_nl sa;
	int fd = socket(AF_NETLINK, SOCK_RAW, unit);
	if (fd < 0) return -1;
	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_pid = (u32)getpid();
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 && errno != EADDRINUSE) {
		close(fd);
		return -1;
	}
	nl_fd = fd;
	nl_seq = 0;
	return fd;
}

static long nl_xfer(u32 op, u64 arg)
{
	unsigned char sbuf[NLMSG_HDRLEN + sizeof(WIND_NL_MSG)];
	unsigned char rbuf[NLMSG_HDRLEN + sizeof(WIND_NL_MSG)];
	struct nlmsghdr *nlh, *rnlh;
	struct sockaddr_nl sa;
	struct iovec iov;
	struct msghdr msg;
	WIND_NL_MSG *m;
	ssize_t n;

	memset(sbuf, 0, sizeof(sbuf));
	nlh = (struct nlmsghdr *)sbuf;
	nlh->nlmsg_len = NLMSG_LENGTH(sizeof(WIND_NL_MSG));
	nlh->nlmsg_seq = ++nl_seq;
	nlh->nlmsg_pid = 0;
	m = (WIND_NL_MSG *)NLMSG_DATA(nlh);
	m->magic = WIND_NL_MAGIC;
	m->op = op;
	m->arg = arg;
	m->result = 0;

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	iov.iov_base = sbuf;
	iov.iov_len = nlh->nlmsg_len;
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof(sa);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	if (sendmsg(nl_fd, &msg, 0) < 0)
		return -errno;

	n = recv(nl_fd, rbuf, sizeof(rbuf), MSG_DONTWAIT);
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
		int attempt;
		for (attempt = 0; attempt < 2; attempt++) {
			struct pollfd pfd;
			pfd.fd = nl_fd;
			pfd.events = POLLIN;
			pfd.revents = 0;
			if (poll(&pfd, 1, 50) > 0) {
				n = recv(nl_fd, rbuf, sizeof(rbuf), MSG_DONTWAIT);
				break;
			}
		}
	}
	if (n < (ssize_t)(NLMSG_HDRLEN + sizeof(WIND_NL_MSG)))
		return (n < 0) ? -errno : -ETIMEDOUT;
	rnlh = (struct nlmsghdr *)rbuf;
	if (rnlh->nlmsg_len < NLMSG_LENGTH(sizeof(WIND_NL_MSG)))
		return -EBADMSG;
	m = (WIND_NL_MSG *)NLMSG_DATA(rnlh);
	if (m->magic != WIND_NL_MAGIC)
		return -EBADMSG;
	return (long)m->result;
}

/* ============================================================
 * 四、操作分发 (请求 payload -> 驱动 -> 响应 payload)
 * ============================================================ */

static long dispatch(u32 op, const u8 *in, u32 inlen, u8 *out, u32 *outlen)
{
	switch (op) {

	case OP_BIND: {
		u32 pid;
		if (inlen < 4) return -EINVAL;
		pid = ld32(in);
		return nl_xfer(OP_BIND, (u64)pid);
	}

	case OP_UNBIND:
		return nl_xfer(OP_UNBIND, 0);

	case OP_READ_MEM: {
		COPY_MEMORY cm;
		long r;
		if (inlen < 16) return -EINVAL;
		cm.pid = (i32)ld32(in);
		cm.addr = ld64(in + 4);
		cm.size = (size_t)ld32(in + 12);
		if (cm.size > MAX_OUT) return -E2BIG;
		cm.buffer = out;
		r = nl_xfer(OP_READ_MEM, (u64)(uintptr_t)&cm);
		*outlen = (r == 0) ? (u32)cm.size : 0;
		return r;
	}

	case OP_WRITE_MEM: {
		COPY_MEMORY cm;
		if (inlen < 16) return -EINVAL;
		cm.pid = (i32)ld32(in);
		cm.addr = ld64(in + 4);
		cm.size = (size_t)ld32(in + 12);
		if (cm.size > MAX_PAYLOAD || inlen < 16 + cm.size) return -EINVAL;
		cm.buffer = (void *)(in + 16);
		*outlen = 0;
		return nl_xfer(OP_WRITE_MEM, (u64)(uintptr_t)&cm);
	}

	case OP_READ_BATCH: {
		BATCH_HEAD *bh;
		BATCH_ITEM *items;
		u32 count, i, total = 0;
		long r;
		if (inlen < 4) return -EINVAL;
		count = ld32(in);
		if (count > BATCH_MAX) return -EINVAL;
		items = calloc(count, sizeof(BATCH_ITEM));
		if (!items) return -ENOMEM;
		{
			u8 *buf = malloc(MAX_OUT);
			if (!buf) { free(items); return -ENOMEM; }
			u8 *wp = buf;
			const u8 *p = in + 4;
			for (i = 0; i < count; i++) {
				items[i].addr = ld64(p); p += 8;
				items[i].size = (size_t)ld32(p); p += 4;
				items[i].buffer = wp;
				wp += items[i].size;
				total += items[i].size;
			}
			if (total > MAX_OUT) { free(buf); free(items); return -E2BIG; }
			bh = calloc(1, sizeof(BATCH_HEAD) + count * sizeof(BATCH_ITEM));
			if (!bh) { free(buf); free(items); return -ENOMEM; }
			bh->count = count;
			memcpy((u8 *)bh + sizeof(BATCH_HEAD), items, count * sizeof(BATCH_ITEM));
			/* 重定向 item.buffer 到连续 buf */
			{
				BATCH_ITEM *d = (BATCH_ITEM *)((u8 *)bh + sizeof(BATCH_HEAD));
				u8 *wp2 = buf;
				for (i = 0; i < count; i++) { d[i].buffer = wp2; wp2 += d[i].size; }
			}
			r = nl_xfer(OP_READ_BATCH, (u64)(uintptr_t)bh);
			if (r == 0) { memcpy(out, buf, total); *outlen = total; }
			else *outlen = 0;
			free(bh); free(buf); free(items);
			return r;
		}
	}

	case OP_WRITE_BATCH: {
		/* 保留: 同 READ_BATCH 反向; 首版省略, 走单次 WRITE_MEM 即可 */
		return -ENOTSUP;
	}

	case OP_SET_MODE: {
		MODE_REQUEST mr;
		if (inlen < 4) return -EINVAL;
		mr.mode = ld32(in);
		*outlen = 0;
		return nl_xfer(OP_SET_MODE, (u64)(uintptr_t)&mr);
	}

	case OP_MODULE_BASE: {
		MODULE_BASE mb;
		char name[64];
		long r;
		if (inlen < 8) return -EINVAL;
		mb.pid = (i32)ld32(in);
		{
			u32 nl = ld32(in + 4);
			if (nl > 63) return -EINVAL;
			memcpy(name, in + 8, nl);
			name[nl] = 0;
		}
		mb.name = name;
		mb.base = 0;
		r = nl_xfer(OP_MODULE_BASE, (u64)(uintptr_t)&mb);
		if (r == 0) { st64(out, mb.base); *outlen = 8; }
		else *outlen = 0;
		return r;
	}

	case OP_GYRO_SET: {
		GYRO_REQUEST gr;
		if (inlen < 12) return -EINVAL;
		gr.rx = ld32(in); gr.ry = ld32(in + 4); gr.rz = ld32(in + 8);
		*outlen = 0;
		return nl_xfer(OP_GYRO_SET, (u64)(uintptr_t)&gr);
	}

	case OP_GYRO_ENABLE: {
		if (inlen < 4) return -EINVAL;
		return nl_xfer(OP_GYRO_ENABLE, (u64)ld32(in));
	}

	case OP_GYRO_STOP:
		*outlen = 0;
		return nl_xfer(OP_GYRO_STOP, 0);

	case OP_GYRO_RESUME:
		*outlen = 0;
		return nl_xfer(OP_GYRO_RESUME, 0);

	case OP_PAGE_HOOK: {
		PAGE_HOOK_REQUEST r;
		if (inlen < 20) return -EINVAL;
		memset(&r, 0, sizeof(r));
		r.action = ld32(in);
		r.address = ld64(in + 4);
		r.patch_size = ld32(in + 12);
		r.flags = ld32(in + 16);
		if (r.patch_size > PAGE_HOOK_PATCH_MAX) return -EINVAL;
		if (r.action == PAGE_HOOK_INSTALL && r.patch_size > 0) {
			if (inlen < 20 + r.patch_size) return -EINVAL;
			r.patch_buffer = (u64)(uintptr_t)(in + 20);
		} else {
			r.patch_buffer = 0;
		}
		*outlen = 0;
		return nl_xfer(OP_PAGE_HOOK, (u64)(uintptr_t)&r);
	}

	case OP_HOOK_VIEW: {
		HOOK_VIEW_REQUEST r;
		if (inlen < 12) return -EINVAL;
		r.view = PAGE_HOOK_VIEW_DATA;
		r.address = ld64(in + 4);
		*outlen = 0;
		return nl_xfer(OP_HOOK_VIEW, (u64)(uintptr_t)&r);
	}

	case OP_PAGEHOOK_STAT: {
		PAGEHOOK_STAT st;
		long r;
		memset(&st, 0, sizeof(st));
		r = nl_xfer(OP_PAGEHOOK_STAT, (u64)(uintptr_t)&st);
		if (r == 0) { memcpy(out, &st, sizeof(st)); *outlen = sizeof(st); }
		else *outlen = 0;
		return r;
	}

	case OP_STATS: {
		u8 st[STATS_RAW_MAX];
		long r;
		memset(st, 0, sizeof(st));
		r = nl_xfer(OP_STATS, (u64)(uintptr_t)st);
		if (r == 0) { memcpy(out, st, sizeof(st)); *outlen = sizeof(st); }
		else *outlen = 0;
		return r;
	}

	case OP_CLONEBP_REMOVE:
		*outlen = 0;
		return nl_xfer(OP_CLONEBP_REMOVE, 0);

	case OP_CLONEBP_SET:
	case OP_CLONEBP_GET_CONFIG:
		/* 克隆页断点结构较大且含变长点数组, 首版透传原始字节给驱动
		 * 会因内嵌指针失效, 故明确拒绝, 提示走 OP_PAGE_HOOK 路径。 */
		return -ENOTSUP;

	default:
		return -ENOTSUP;
	}
}

/* ============================================================
 * 五、安全信道 (TCP + AEAD 分帧)
 * ============================================================ */

static u8 KEY[32];
static int have_key;

static int hexval(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int parse_key(const char *s)
{
	int i;
	if (strlen(s) != 64) return -1;
	for (i = 0; i < 32; i++) {
		int hi = hexval(s[2*i]), lo = hexval(s[2*i+1]);
		if (hi < 0 || lo < 0) return -1;
		KEY[i] = (u8)((hi << 4) | lo);
	}
	have_key = 1;
	return 0;
}

static void make_nonce(u8 nonce[12], u64 counter, u32 dir)
{
	st64(nonce, counter);
	st32(nonce + 8, dir);
}

static int send_frame(int fd, u64 *ctr, u32 dir, const u8 *plain, u32 plen)
{
	u8 nonce[12];
	u8 *cipher;
	u8 tag[16];
	u32 frame_len = plen + 16;
	u8 lenbuf[4];
	ssize_t w;

	cipher = malloc(plen);
	if (!cipher) return -1;
	make_nonce(nonce, *ctr, dir);
	aead_encrypt(KEY, nonce, NULL, 0, plain, plen, cipher, tag);
	(*ctr)++;

	st32(lenbuf, frame_len);
	if (send(fd, lenbuf, 4, MSG_NOSIGNAL) != 4) { free(cipher); return -1; }
	w = send(fd, cipher, plen, MSG_NOSIGNAL);
	if (w != (ssize_t)plen) { free(cipher); return -1; }
	w = send(fd, tag, 16, MSG_NOSIGNAL);
	free(cipher);
	return (w == 16) ? 0 : -1;
}

static int recv_exact(int fd, u8 *buf, size_t n)
{
	size_t got = 0;
	while (got < n) {
		ssize_t r = recv(fd, buf + got, n - got, 0);
		if (r <= 0) return -1;
		got += (size_t)r;
	}
	return 0;
}

static int recv_frame(int fd, u64 *ctr, u32 dir, u8 **plain, u32 *plen)
{
	u8 lenbuf[4];
	u32 frame_len;
	u8 *cipher, *tag;
	u8 nonce[12];
	u8 *out;

	if (recv_exact(fd, lenbuf, 4) < 0) return -1;
	frame_len = ld32(lenbuf);
	if (frame_len < 16 || frame_len > MAX_PAYLOAD + 16) return -1;
	cipher = malloc(frame_len - 16);
	tag = malloc(16);
	if (!cipher || !tag) { free(cipher); free(tag); return -1; }
	if (recv_exact(fd, cipher, frame_len - 16) < 0) { free(cipher); free(tag); return -1; }
	if (recv_exact(fd, tag, 16) < 0) { free(cipher); free(tag); return -1; }

	out = malloc(frame_len - 16);
	make_nonce(nonce, *ctr, dir);
	if (!aead_decrypt(KEY, nonce, NULL, 0, cipher, frame_len - 16, tag, out)) {
		free(cipher); free(tag); free(out);
		return -2; /* 认证失败 */
	}
	(*ctr)++;
	free(cipher); free(tag);
	*plain = out;
	*plen = frame_len - 16;
	return 0;
}

/* ============================================================
 * 六、服务端
 * ============================================================ */

static int serve(int port)
{
	int sfd, cfd;
	struct sockaddr_in sa;
	socklen_t sl;
	u64 rx_ctr, tx_ctr;

	sfd = socket(AF_INET, SOCK_STREAM, 0);
	if (sfd < 0) { perror("socket"); return 1; }
	{
		int one = 1;
		setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	}
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons((u16)port);
	if (bind(sfd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { perror("bind"); return 1; }
	if (listen(sfd, 4) < 0) { perror("listen"); return 1; }

	if (nl_open(NL_UNIT) < 0) {
		fprintf(stderr, "[ - ] netlink unit=%d 打开失败: %s (请确认 wind.ko 已加载)\n",
			NL_UNIT, strerror(errno));
	}

	fprintf(stderr, "[ + ] wndr serve 监听 0.0.0.0:%d, netlink unit=%d\n", port, NL_UNIT);

	for (;;) {
		sl = sizeof(sa);
		cfd = accept(sfd, (struct sockaddr *)&sa, &sl);
		if (cfd < 0) { perror("accept"); continue; }
		fprintf(stderr, "[ + ] 客户端 %s:%d 已连接\n",
			inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));

		rx_ctr = 1; tx_ctr = 1;
		for (;;) {
			u8 *req = NULL;
			u32 reqlen = 0;
			u8 resp[MAX_OUT + 64];
			u32 resplen = 0;
			u8 *resp_plain;
			u32 seq, op;
			i64 result;

			int rc = recv_frame(cfd, &rx_ctr, 0, &req, &reqlen);
			if (rc == -2) {
				fprintf(stderr, "[ - ] 认证失败 (密钥不匹配), 断开\n");
				break;
			}
			if (rc < 0) {
				fprintf(stderr, "[ - ] 客户端断开\n");
				break;
			}

			if (reqlen < 8) { free(req); break; }
			seq = ld32(req);
			op = ld32(req + 4);

			if (op == OP_HELLO) {
				result = 0;
				resplen = 0;
			} else {
				result = dispatch(op, req + 8, reqlen - 8, resp, &resplen);
			}

			{
				u32 hdr = 4 + 8 + 4;
				resp_plain = malloc(hdr + resplen);
				st32(resp_plain, seq);
				st64(resp_plain + 4, (u64)result);
				st32(resp_plain + 12, resplen);
				if (resplen) memcpy(resp_plain + 16, resp, resplen);
				send_frame(cfd, &tx_ctr, 1, resp_plain, hdr + resplen);
				free(resp_plain);
			}
			free(req);
		}
		close(cfd);
	}
}

/* ============================================================
 * 七、客户端
 * ============================================================ */

static int connect_server(const char *host, int port)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in sa;
	if (fd < 0) { perror("socket"); return -1; }
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((u16)port);
	if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
		fprintf(stderr, "[ - ] 无效主机: %s\n", host);
		close(fd);
		return -1;
	}
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		perror("connect");
		close(fd);
		return -1;
	}
	return fd;
}

/* 发一条请求, 收一条响应, 打印 result。返回驱动返回值。 */
static long call1(int fd, u64 *rx, u64 *tx, u32 op, const u8 *payload, u32 plen,
		  u8 *out, u32 *outlen)
{
	u8 *req = malloc(8 + plen);
	u8 *resp = NULL;
	u32 resp_len;
	i64 result;
	u32 seq = 1;

	st32(req, seq);
	st32(req + 4, op);
	if (plen) memcpy(req + 8, payload, plen);

	if (send_frame(fd, tx, 0, req, 8 + plen) < 0) { free(req); return -1; }
	free(req);

	if (recv_frame(fd, rx, 1, &resp, &resp_len) < 0) {
		fprintf(stderr, "[ - ] 收响应失败\n");
		return -1;
	}
	if (resp_len < 16) { free(resp); return -1; }
	result = (i64)ld64(resp + 4);
	{
		u32 ol = ld32(resp + 12);
		if (out && outlen && ol) {
			memcpy(out, resp + 16, ol);
			*outlen = ol;
		} else if (outlen) {
			*outlen = 0;
		}
	}
	free(resp);
	return (long)result;
}

static u64 parse_addr(const char *s)
{
	return strtoull(s, NULL, 0);
}

static void dump_hex(const u8 *p, u32 n)
{
	u32 i;
	for (i = 0; i < n; i++)
		printf("%02x", p[i]);
	printf("\n");
}

static int client_cmd(const char *host, int port, int argc, char **argv)
{
	int fd = connect_server(host, port);
	u64 rx = 1, tx = 1;
	u8 out[MAX_OUT];
	u32 outlen;
	long r;
	const char *cmd;

	if (fd < 0) return 1;
	if (argc < 1) { fprintf(stderr, "usage: ... <cmd> ...\n"); close(fd); return 1; }
	cmd = argv[0];

	if (!strcmp(cmd, "hello")) {
		r = call1(fd, &rx, &tx, OP_HELLO, NULL, 0, out, &outlen);
		printf("hello rc=%ld\n", r);
	}
	else if (!strcmp(cmd, "bind")) {
		u8 p[4];
		if (argc < 2) { fprintf(stderr, "bind <pid>\n"); close(fd); return 1; }
		st32(p, (u32)atoi(argv[1]));
		r = call1(fd, &rx, &tx, OP_BIND, p, 4, out, &outlen);
		printf("bind rc=%ld\n", r);
	}
	else if (!strcmp(cmd, "unbind")) {
		r = call1(fd, &rx, &tx, OP_UNBIND, NULL, 0, out, &outlen);
		printf("unbind rc=%ld\n", r);
	}
	else if (!strcmp(cmd, "read")) {
		u8 p[16];
		u32 size;
		if (argc < 3) { fprintf(stderr, "read <pid> <addrhex> <size>\n"); close(fd); return 1; }
		st32(p, (u32)atoi(argv[1]));
		st64(p + 4, parse_addr(argv[2]));
		size = (u32)atoi(argv[3]);
		st32(p + 12, size);
		r = call1(fd, &rx, &tx, OP_READ_MEM, p, 16, out, &outlen);
		printf("read rc=%ld len=%u\n", r, outlen);
		if (r == 0 && outlen) { printf("data="); dump_hex(out, outlen); }
	}
	else if (!strcmp(cmd, "write")) {
		/* write <pid> <addrhex> <hexbytes> */
		u8 *p;
		u32 hlen, i;
		if (argc < 3) { fprintf(stderr, "write <pid> <addrhex> <hexbytes>\n"); close(fd); return 1; }
		hlen = (u32)strlen(argv[3]);
		p = malloc(16 + hlen / 2);
		st32(p, (u32)atoi(argv[1]));
		st64(p + 4, parse_addr(argv[2]));
		st32(p + 12, hlen / 2);
		for (i = 0; i + 1 < hlen; i += 2) {
			int hi = hexval(argv[3][i]), lo = hexval(argv[3][i+1]);
			p[16 + i/2] = (u8)((hi << 4) | lo);
		}
		r = call1(fd, &rx, &tx, OP_WRITE_MEM, p, 16 + hlen/2, out, &outlen);
		printf("write rc=%ld\n", r);
		free(p);
	}
	else if (!strcmp(cmd, "mode")) {
		u8 p[4];
		if (argc < 2) { fprintf(stderr, "mode <0|1>\n"); close(fd); return 1; }
		st32(p, (u32)atoi(argv[1]));
		r = call1(fd, &rx, &tx, OP_SET_MODE, p, 4, out, &outlen);
		printf("mode rc=%ld\n", r);
	}
	else if (!strcmp(cmd, "modulebase")) {
		u8 *p;
		u32 nl;
		if (argc < 3) { fprintf(stderr, "modulebase <pid> <name>\n"); close(fd); return 1; }
		nl = (u32)strlen(argv[2]);
		p = malloc(8 + nl);
		st32(p, (u32)atoi(argv[1]));
		st32(p + 4, nl);
		memcpy(p + 8, argv[2], nl);
		r = call1(fd, &rx, &tx, OP_MODULE_BASE, p, 8 + nl, out, &outlen);
		printf("modulebase rc=%ld", r);
		if (r == 0 && outlen == 8) printf(" base=0x%llx", (unsigned long long)ld64(out));
		printf("\n");
		free(p);
	}
	else if (!strcmp(cmd, "pagehook")) {
		/* pagehook <pid> <addrhex> <hexpatch>   (先 bind 再装) */
		u8 *p;
		u32 hlen, i, patchlen;
		if (argc < 4) { fprintf(stderr, "pagehook <pid> <addrhex> <hexpatch>\n"); close(fd); return 1; }
		{
			u8 bp[4];
			st32(bp, (u32)atoi(argv[1]));
			r = call1(fd, &rx, &tx, OP_BIND, bp, 4, out, &outlen);
			if (r != 0) { printf("bind rc=%ld\n", r); close(fd); return 1; }
		}
		hlen = (u32)strlen(argv[3]);
		patchlen = hlen / 2;
		p = malloc(20 + patchlen);
		st32(p, PAGE_HOOK_INSTALL);
		st64(p + 4, parse_addr(argv[2]));
		st32(p + 12, patchlen);
		st32(p + 16, 0);
		for (i = 0; i + 1 < hlen; i += 2) {
			int hi = hexval(argv[3][i]), lo = hexval(argv[3][i+1]);
			p[20 + i/2] = (u8)((hi << 4) | lo);
		}
		r = call1(fd, &rx, &tx, OP_PAGE_HOOK, p, 20 + patchlen, out, &outlen);
		printf("pagehook rc=%ld\n", r);
		free(p);
	}
	else if (!strcmp(cmd, "pageunhook")) {
		u8 p[20];
		if (argc < 3) { fprintf(stderr, "pageunhook <pid> <addrhex>\n"); close(fd); return 1; }
		{
			u8 bp[4];
			st32(bp, (u32)atoi(argv[1]));
			r = call1(fd, &rx, &tx, OP_BIND, bp, 4, out, &outlen);
			if (r != 0) { printf("bind rc=%ld\n", r); close(fd); return 1; }
		}
		memset(p, 0, sizeof(p));
		st32(p, PAGE_HOOK_REMOVE);
		st64(p + 4, parse_addr(argv[2]));
		r = call1(fd, &rx, &tx, OP_PAGE_HOOK, p, 20, out, &outlen);
		printf("pageunhook rc=%ld\n", r);
	}
	else if (!strcmp(cmd, "pagestat")) {
		PAGEHOOK_STAT st;
		r = call1(fd, &rx, &tx, OP_PAGEHOOK_STAT, NULL, 0, out, &outlen);
		printf("pagestat rc=%ld", r);
		if (r == 0 && outlen >= sizeof(st)) {
			memcpy(&st, out, sizeof(st));
			printf(" pages=%u used=%u ifault=%llu dfault=%llu switch=%llu\n",
				st.page_cnt, st.page_cnt_used,
				(unsigned long long)st.ifault, (unsigned long long)st.dfault,
				(unsigned long long)st.switch_cnt);
		} else printf("\n");
	}
	else if (!strcmp(cmd, "gyro_set")) {
		u8 p[12];
		if (argc < 4) { fprintf(stderr, "gyro_set <x> <y> <z>  (float 位模式或 0)\n"); close(fd); return 1; }
		st32(p, (u32)strtoul(argv[1], NULL, 0));
		st32(p + 4, (u32)strtoul(argv[2], NULL, 0));
		st32(p + 8, (u32)strtoul(argv[3], NULL, 0));
		r = call1(fd, &rx, &tx, OP_GYRO_SET, p, 12, out, &outlen);
		printf("gyro_set rc=%ld\n", r);
	}
	else if (!strcmp(cmd, "gyro_enable")) {
		u8 p[4];
		if (argc < 2) { fprintf(stderr, "gyro_enable <0|1>\n"); close(fd); return 1; }
		st32(p, (u32)atoi(argv[1]));
		r = call1(fd, &rx, &tx, OP_GYRO_ENABLE, p, 4, out, &outlen);
		printf("gyro_enable rc=%ld\n", r);
	}
	else {
		fprintf(stderr, "未知命令: %s\n", cmd);
		fprintf(stderr, "命令: hello bind unbind read write mode modulebase pagehook pageunhook pagestat gyro_set gyro_enable\n");
		close(fd);
		return 1;
	}

	close(fd);
	return (r == 0) ? 0 : 1;
}

/* ============================================================
 * 八、自测 (RFC 8439 向量) 与 main
 * ============================================================ */

static int selftest(void)
{
	static const u8 key[32] = {
		0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
		0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
	};
	static const u8 nonce[12] = { 0x07,0,0,0, 0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47 };
	static const u8 aad[12] = { 0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7 };
	static const u8 pt[] = {
		0x4c,0x61,0x64,0x69,0x65,0x73,0x20,0x61,0x6e,0x64,0x20,0x47,0x65,0x6e,0x74,0x6c,
		0x65,0x6d,0x65,0x6e,0x20,0x6f,0x66,0x20,0x74,0x68,0x65,0x20,0x63,0x6c,0x61,0x73,
		0x73,0x20,0x6f,0x66,0x20,0x27,0x39,0x39,0x3a,0x20,0x49,0x66,0x20,0x49,0x20,0x63,
		0x6f,0x75,0x6c,0x64,0x20,0x6f,0x66,0x66,0x65,0x72,0x20,0x79,0x6f,0x75,0x20,0x6f,
		0x6e,0x6c,0x79,0x20,0x6f,0x6e,0x65,0x20,0x74,0x69,0x70,0x20,0x66,0x6f,0x72,0x20,
		0x74,0x68,0x65,0x20,0x66,0x75,0x74,0x75,0x72,0x65,0x2c,0x20,0x73,0x75,0x6e,0x73,
		0x63,0x72,0x65,0x65,0x6e,0x20,0x77,0x6f,0x75,0x6c,0x64,0x20,0x62,0x65,0x20,0x69,
		0x74,0x2e
	};
	static const u8 expect_ct[] = {
		0xd3,0x1a,0x8d,0x34,0x64,0x8e,0x60,0xdb,0x7b,0x86,0xaf,0xbc,0x53,0xef,0x7e,0xc2,
		0xa4,0xad,0xed,0x51,0x29,0x6e,0x08,0xfe,0xa9,0xe2,0xb5,0xa7,0x36,0xee,0x62,0xd6,
		0x3d,0xbe,0xa4,0x5e,0x8c,0xa9,0x67,0x12,0x82,0xfa,0xfb,0x69,0xda,0x92,0x72,0x8b,
		0x1a,0x71,0xde,0x0a,0x9e,0x06,0x0b,0x29,0x05,0xd6,0xa5,0xb6,0x7e,0xcd,0x3b,0x36,
		0x92,0xdd,0xbd,0x7f,0x2d,0x77,0x8b,0x8c,0x98,0x03,0xae,0xe3,0x28,0x09,0x1b,0x58,
		0xfa,0xb3,0x24,0xe4,0xfa,0xd6,0x75,0x94,0x55,0x85,0x80,0x8b,0x48,0x31,0xd7,0xbc,
		0x3f,0xf4,0xde,0xf0,0x8e,0x4b,0x7a,0x9d,0xe5,0x76,0xd2,0x65,0x86,0xce,0xc6,0x4b,
		0x61,0x16
	};
	static const u8 expect_tag[16] = {
		0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91
	};
	u8 ct[sizeof(pt)], tag[16], rt[sizeof(pt)];
	size_t ptlen = sizeof(pt);

	aead_encrypt(key, nonce, aad, sizeof(aad), pt, ptlen, ct, tag);
	if (memcmp(ct, expect_ct, ptlen) != 0 || memcmp(tag, expect_tag, 16) != 0) {
		fprintf(stderr, "selftest FAIL\n");
		return 1;
	}
	if (!aead_decrypt(key, nonce, aad, sizeof(aad), ct, ptlen, tag, rt)) {
		fprintf(stderr, "selftest decrypt FAIL\n");
		return 1;
	}
	if (memcmp(rt, pt, ptlen) != 0) {
		fprintf(stderr, "selftest roundtrip FAIL\n");
		return 1;
	}
	printf("selftest OK (RFC 8439)\n");
	return 0;
}

static void usage(const char *p)
{
	fprintf(stderr,
		"用法:\n"
		"  %s serve <port> <keyhex>                      目标设备监听\n"
		"  %s call <host> <port> <keyhex> <cmd> ...      协同设备调用\n"
		"  %s selftest                                   自测加密向量\n"
		"\n命令: hello bind unbind read write mode modulebase\n"
		"      pagehook pageunhook pagestat gyro_set gyro_enable\n"
		"示例:\n"
		"  serve: %s serve 7200 000102...9f\n"
		"  call : %s call 192.168.1.10 7200 <key> read 1234 0x7f00000000 16\n"
		"  call : %s call 192.168.1.10 7200 <key> pagehook 1234 0x400140 1f2003d5\n",
		p, p, p, p, p, p);
}

int main(int argc, char **argv)
{
	if (argc < 2) { usage(argv[0]); return 1; }

	if (!strcmp(argv[1], "selftest"))
		return selftest();

	if (argc < 4) { usage(argv[0]); return 1; }

	if (!strcmp(argv[1], "serve")) {
		int port = atoi(argv[2]);
		if (parse_key(argv[3]) < 0) { fprintf(stderr, "key 必须是 64 位十六进制\n"); return 1; }
		return serve(port);
	}
	if (!strcmp(argv[1], "call")) {
		int port;
		if (argc < 6) { usage(argv[0]); return 1; }
		port = atoi(argv[3]);
		if (parse_key(argv[4]) < 0) { fprintf(stderr, "key 必须是 64 位十六进制\n"); return 1; }
		return client_cmd(argv[2], port, argc - 5, argv + 5);
	}

	usage(argv[0]);
	return 1;
}
