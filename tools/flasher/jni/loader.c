#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdint.h>

#include "loader.h"
#include "payload.h"
#include "inflate.h"
#include <unistd.h>
#include <sys/syscall.h>
/*
 * syscall 号按架构区分：313/319 是 x86_64 的值，
 * aarch64 上 finit_module=273、memfd_create=279。
 * 用错号会返回 ENOENT，看起来像"文件不存在"，实际是调错了系统调用。
 */
#if defined(__aarch64__)
#ifndef __NR_finit_module
#define __NR_finit_module 273
#endif
#else
#ifndef __NR_finit_module
#define __NR_finit_module 313
#endif
#endif
#include "chacha20.h"

#define KEY_MASK 0xA5C3E10Fu

static const unsigned int k_obf[8] = {
	0x1cbad691u, 0xb0bfab70u, 0x714cc6ccu, 0x43c8406du,
	0x9f972c1eu, 0xb85191f7u, 0x7ce5af84u, 0xa66b8e3au
};

static void key_build(unsigned char key[32])
{
	int i;

	for (i = 0; i < 8; i++) {
		unsigned int w = k_obf[i] ^ KEY_MASK;

		key[i * 4]     = (unsigned char)(w);
		key[i * 4 + 1] = (unsigned char)(w >> 8);
		key[i * 4 + 2] = (unsigned char)(w >> 16);
		key[i * 4 + 3] = (unsigned char)(w >> 24);
	}
}

static int b64_val(int c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

static unsigned char *b64_decode(const char *in, size_t inlen, size_t *outlen)
{
	unsigned char *out;
	size_t cap = inlen / 4 * 3 + 4;
	size_t o = 0;
	unsigned int acc = 0;
	int bits = 0;
	size_t i;

	out = malloc(cap);
	if (!out)
		return NULL;

	for (i = 0; i < inlen; i++) {
		int v = b64_val((unsigned char)in[i]);

		if (v < 0) {
			if (in[i] == '=')
				break;
			continue;
		}
		acc = (acc << 6) | (unsigned int)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			if (o >= cap)
				break;
			out[o++] = (unsigned char)((acc >> bits) & 0xFF);
		}
	}
	*outlen = o;
	return out;
}

static int current_release(char *buf, size_t cap)
{
	FILE *f;
	const char *force = getenv("WIND_KVER_FORCE");
	char line[512];
	char *p, *e;
	size_t n;

	if (force && force[0]) {
		n = strlen(force);
		if (n == 0 || n >= cap)
			return -1;
		memcpy(buf, force, n);
		buf[n] = 0;
		return 0;
	}

	f = fopen("/proc/version", "r");
	if (!f)
		return -1;
	if (!fgets(line, (int)sizeof(line), f)) {
		fclose(f);
		return -1;
	}
	fclose(f);

	p = strstr(line, "version ");
	if (!p)
		return -1;
	p += 8;
	e = strchr(p, ' ');
	n = e ? (size_t)(e - p) : strlen(p);
	if (n == 0 || n >= cap)
		return -1;
	memcpy(buf, p, n);
	buf[n] = 0;
	return 0;
}

static int major_minor(const char *in, char *out, size_t cap)
{
	size_t n = 0;
	int dot = 0;

	if (!in)
		return -1;
	while (in[n] && n + 1 < cap) {
		if (in[n] >= '0' && in[n] <= '9') {
			out[n] = in[n];
			n++;
			continue;
		}
		if (in[n] == '.' && dot == 0) {
			out[n] = '.';
			n++;
			dot = 1;
			continue;
		}
		break;
	}
	if (n == 0)
		return -1;
	out[n] = 0;
	return 0;
}

static long patch_level(const char *in)
{
	long v = 0;
	int seg = 0;

	if (!in)
		return -1;
	while (*in) {
		if (*in == '.') {
			if (++seg == 2) {
				while (*in >= '0' && *in <= '9') {
					v = v * 10 + (*in - '0');
					in++;
				}
				return v;
			}
			v = 0;
			in++;
			continue;
		}
		if (*in < '0' || *in > '9')
			return -1;
		in++;
	}
	return -1;
}

static int ver3(const char *in, long *maj, long *min, long *pat)
{
	long v[3] = { 0, 0, 0 };
	int seg = 0;

	if (!in)
		return -1;
	while (*in) {
		if (*in >= '0' && *in <= '9') {
			v[seg] = v[seg] * 10 + (*in - '0');
			in++;
			continue;
		}
		if (*in == '.' && seg < 2) {
			seg++;
			in++;
			continue;
		}
		break;
	}
	if (seg == 0 && v[0] == 0)
		return -1;
	*maj = v[0];
	*min = v[1];
	*pat = v[2];
	return 0;
}

static const struct wind_payload *pick_payload(const char *release, const char *family)
{
	char want[8];
	const struct wind_payload *exact = NULL;
	const struct wind_payload *loose = NULL;
	const struct wind_payload *major = NULL;
	long loose_patch = -1;
	long rel_maj = -1, rel_min = -1, rel_pat = -1;
	long major_min_gap = -1;
	long major_patch = -1;
	int i;

	if (major_minor(release, want, sizeof(want)) != 0)
		return NULL;
	ver3(release, &rel_maj, &rel_min, &rel_pat);

	for (i = 0; i < wind_payload_cnt; i++) {
		char have[8];
		const struct wind_payload *p = &wind_payloads[i];

		if (!p->kver)
			continue;
		/* family 必须一致：vivo 专用包只在 vivo/iQOO 机型上用 */
		if (strcmp(p->family ? p->family : "", family ? family : ""))
			continue;
		if (!strcmp(p->kver, release)) {
			exact = p;
			continue;
		}
		if (major_minor(p->kver, have, sizeof(have)) != 0)
			continue;

		if (!strcmp(have, want)) {
			long pl = patch_level(p->kver);

			if (pl > loose_patch) {
				loose_patch = pl;
				loose = p;
			}
			continue;
		}

		if (rel_maj >= 0) {
			long hmaj = -1, hmin = -1, hpat = -1;
			long gap, pl;

			if (ver3(p->kver, &hmaj, &hmin, &hpat) != 0)
				continue;
			if (hmaj != rel_maj)
				continue;
			if (rel_maj < 5) {
				long rv = rel_maj * 1000000 + rel_min * 1000 + rel_pat;
				long hv = hmaj * 1000000 + hmin * 1000 + hpat;
				gap = (hv > rv ? hv - rv : rv - hv) / 1000 + 1;
			} else {
				gap = hmin > rel_min ? hmin - rel_min : rel_min - hmin;
			}
			pl = hpat;
			if (major_min_gap < 0 || gap < major_min_gap ||
			    (gap == major_min_gap && pl > major_patch)) {
				major_min_gap = gap;
				major_patch = pl;
				major = p;
			}
		}
	}
	if (exact)
		return exact;
	if (loose)
		return loose;
	return major;
}

struct modinfo_loc {
	size_t sh;
	size_t off;
	size_t size;
};

static int find_modinfo(const unsigned char *buf, size_t len, struct modinfo_loc *loc)
{
	uint64_t shoff;
	uint16_t shentsize, shnum, shstrndx;
	size_t names;
	uint64_t i;

	if (len < 64 || buf[0] != 0x7f || buf[1] != 'E' ||
	    buf[2] != 'L' || buf[3] != 'F')
		return -1;
	if (buf[4] != 2 || buf[5] != 1)
		return -1;

	memcpy(&shoff, buf + 0x28, 8);
	memcpy(&shentsize, buf + 0x3A, 2);
	memcpy(&shnum, buf + 0x3C, 2);
	memcpy(&shstrndx, buf + 0x3E, 2);
	if (shentsize < 64 || shnum == 0 || shstrndx >= shnum)
		return -1;
	if (shoff + (uint64_t)shentsize * shnum > len)
		return -1;

	{
		size_t tab = (size_t)(shoff + (uint64_t)shentsize * shstrndx);

		memcpy(&names, buf + tab + 0x18, 8);
		if (names >= len)
			return -1;
	}

	for (i = 0; i < shnum; i++) {
		size_t sh = (size_t)(shoff + i * shentsize);
		uint32_t nameoff;
		uint64_t off, size;
		const char *nm;

		memcpy(&nameoff, buf + sh, 4);
		memcpy(&off, buf + sh + 0x18, 8);
		memcpy(&size, buf + sh + 0x20, 8);
		if (names + nameoff >= len)
			continue;
		nm = (const char *)(buf + names + nameoff);
		if (strcmp(nm, ".modinfo") != 0)
			continue;
		if (off > len || off + size > len)
			return -1;
		loc->sh = sh;
		loc->off = (size_t)off;
		loc->size = (size_t)size;
		return 0;
	}
	return -1;
}

static unsigned char *fix_vermagic(unsigned char *buf, size_t *lenp, const char *release)
{
	const char *tag = "vermagic=";
	size_t taglen = strlen(tag);
	size_t devlen = strlen(release);
	struct modinfo_loc ml;
	unsigned char *val;
	const unsigned char *suf;
	char sufbuf[128];
	size_t toklen = 0, suflen, newlen;
	size_t pos, end, bn = 0, newoff, cap;
	unsigned char *blob, *nb;
	uint64_t o64, s64;

	val = memmem(buf, *lenp, tag, taglen);
	if (!val)
		return buf;
	val += taglen;

	while (val + toklen < buf + *lenp && val[toklen] != ' ' && val[toklen] != 0)
		toklen++;
	if (val + toklen >= buf + *lenp)
		return buf;

	suflen = strnlen((const char *)(val + toklen),
			 (size_t)(buf + *lenp - (val + toklen)));
	if (suflen >= sizeof(sufbuf))
		return buf;
	memcpy(sufbuf, val + toklen, suflen);
	sufbuf[suflen] = 0;
	suf = (const unsigned char *)sufbuf;
	newlen = devlen + suflen;

	if (toklen == devlen && !memcmp(val, release, devlen))
		return buf;

	if (devlen <= toklen) {
		memcpy(val, release, devlen);
		memcpy(val + devlen, suf, suflen);
		val[newlen] = 0;
		return buf;
	}

	if (find_modinfo(buf, *lenp, &ml) != 0)
		return buf;

	if ((size_t)(val - buf) + newlen + 1 <= ml.off + ml.size) {
		memcpy(val, release, devlen);
		memcpy(val + devlen, suf, suflen);
		val[newlen] = 0;
		return buf;
	}

	cap = ml.size + devlen + suflen + 128;
	blob = malloc(cap);
	if (!blob)
		return buf;

	pos = ml.off;
	end = ml.off + ml.size;
	while (pos < end) {
		const unsigned char *e = buf + pos;
		size_t elen = strnlen((const char *)e, end - pos);

		if (elen == 0)
			break;
		if (!strncmp((const char *)e, tag, taglen)) {
			bn += (size_t)snprintf((char *)blob + bn, cap - bn,
					       "%s%s%s", tag, release,
					       (const char *)suf) + 1;
		} else {
			memcpy(blob + bn, e, elen);
			bn += elen;
			blob[bn++] = 0;
		}
		pos += elen + 1;
	}
	while (bn & 7)
		blob[bn++] = 0;

	newoff = (*lenp + 7) & ~(size_t)7;
	nb = realloc(buf, newoff + bn);
	if (!nb) {
		free(blob);
		return buf;
	}
	memset(nb + *lenp, 0, newoff - *lenp);
	memcpy(nb + newoff, blob, bn);
	free(blob);

	o64 = newoff;
	s64 = bn;
	memcpy(nb + ml.sh + 0x18, &o64, 8);
	memcpy(nb + ml.sh + 0x20, &s64, 8);

	*lenp = newoff + bn;
	return nb;
}

const char *wind_payload_family = "";

void wind_payload_set_family(const char *fam)
{
	wind_payload_family = fam ? fam : "";
}

/*
 * 不落盘加载：解压 + 改 vermagic 都在内存里完成，然后
 *   memfd_create -> write -> finit_module
 * memfd 是内存文件，不会在 /data 下留任何文件。
 * 老内核没有 finit_module 时返回 WPE_NO_SUPPORT，由调用方回退落盘。
 */
int wind_payload_load_mem(const char *params)
{
	unsigned char *plain = NULL, *raw = NULL;
	struct wind_payload *hit = NULL;
	size_t plainlen = 0, i;
	char release[64];
	unsigned char key[32];
	long got;
	int fd, r;

	if (wind_payload_cnt <= 0)
		return WPE_NO_PAYLOAD;
	if (current_release(release, sizeof(release)) != 0)
		return WPE_NO_MATCH;

	hit = (struct wind_payload *)pick_payload(release, wind_payload_family);
	if (!hit)
		return WPE_NO_MATCH;

	plain = b64_decode(hit->b64, strlen(hit->b64), &plainlen);
	if (!plain)
		return WPE_BAD_B64;
	if (plainlen != hit->size) {
		free(plain);
		return WPE_BAD_SIZE;
	}
	key_build(key);
	chacha20_xor(plain, plainlen, key, hit->nonce);
	memset(key, 0, sizeof(key));

	if (hit->osize && hit->size != hit->osize) {
		if (plainlen < 18 || plain[0] != 0x1f || plain[1] != 0x8b) {
			memset(plain, 0, plainlen);
			free(plain);
			return WPE_BAD_SIZE;
		}
		raw = malloc(hit->osize);
		if (!raw) {
			memset(plain, 0, plainlen);
			free(plain);
			return WPE_IO;
		}
		got = wind_gunzip(plain, plainlen, raw, hit->osize);
		memset(plain, 0, plainlen);
		free(plain);
		if (got <= 0 || (unsigned int)got != hit->osize) {
			free(raw);
			return WPE_IO;
		}
		plain = raw;
		plainlen = (size_t)got;
	}

	plain = fix_vermagic(plain, &plainlen, release);
	if (!plain)
		return WPE_BAD_SIZE;
	if (plainlen < 4 || plain[0] != 0x7f || plain[1] != 'E') {
		free(plain);
		return WPE_BAD_SIZE;
	}

#if defined(__aarch64__)
#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#else
#ifndef __NR_memfd_create
#define __NR_memfd_create 319
#endif
#endif
	fd = (int)syscall(__NR_memfd_create, "wind", 1 /* MFD_CLOEXEC */);
	if (fd < 0) {
		free(plain);
		return WPE_NO_SUPPORT;
	}
	for (i = 0; i < plainlen; ) {
		ssize_t w = write(fd, plain + i, plainlen - i);

		if (w <= 0) {
			close(fd);
			free(plain);
			return WPE_IO;
		}
		i += (size_t)w;
	}
	memset(plain, 0, plainlen);
	free(plain);

	r = (int)syscall(__NR_finit_module, fd, params ? params : "", 0);
	{
		int saved = errno;

		close(fd);
		if (r != 0) {
			errno = saved;
			printf("[+] finit_module 失败: %s (errno=%d)\n",
			       strerror(saved), saved);
			return WPE_LOAD_FAIL;
		}
	}
	return WPE_OK;
}

int wind_payload_extract(const char *dest)
{
	char release[128];
	const struct wind_payload *hit;
	unsigned char key[32];
	unsigned char *plain = NULL;
	size_t plainlen = 0;
	int i, fd, rc = WPE_OK;
	ssize_t w;

	if (wind_payload_cnt <= 0)
		return WPE_NO_PAYLOAD;

	if (current_release(release, sizeof(release)) != 0)
		return WPE_NO_MATCH;

	hit = pick_payload(release, wind_payload_family);
	if (!hit) {
		char want[32];

		if (major_minor(release, want, sizeof(want)) != 0)
			snprintf(want, sizeof(want), "?");
		printf("\033[31m[+] 没有 %s 的载荷, 可用: ", want);
		for (i = 0; i < wind_payload_cnt; i++)
			printf("%s ", wind_payloads[i].kver);
		printf("\033[0m\n");
		return WPE_NO_MATCH;
	}

	plain = b64_decode(hit->b64, strlen(hit->b64), &plainlen);
	if (!plain)
		return WPE_BAD_B64;
	if (plainlen != hit->size) {
		printf("[+] 解出来 %zu 字节, 头部声明 %u\n", plainlen, hit->size);
		free(plain);
		return WPE_BAD_SIZE;
	}

	key_build(key);
	chacha20_xor(plain, plainlen, key, hit->nonce);
	memset(key, 0, sizeof(key));

	/* 载荷在 mkpayload.py 里是「先 gzip 再 ChaCha20」，所以解完密得到的是
	 * gzip 流，不是 ELF。这里先落盘成 .gz，用 toybox gzip 解开，再读回内存
	 * 改 vermagic。ELF 校验必须放在解压之后，否则每条 gzip 载荷都会被拒。 */
	if (hit->osize && hit->size != hit->osize) {
		unsigned char *raw;
		long got;

		if (plainlen < 18 || plain[0] != 0x1f || plain[1] != 0x8b) {
			unsigned int a = plainlen > 0 ? plain[0] : 0;
			unsigned int b = plainlen > 1 ? plain[1] : 0;

			printf("\033[31m[+]\033[0m 载荷不是 gzip 流: 头 %02x %02x, %zu 字节\n",
			       a, b, plainlen);
			memset(plain, 0, plainlen);
			free(plain);
			return WPE_BAD_SIZE;
		}

		/* 内置解压：不依赖设备上的 gzip/toybox，也不落 .gz 中间文件 */
		raw = malloc(hit->osize);
		if (!raw) {
			memset(plain, 0, plainlen);
			free(plain);
			return WPE_IO;
		}
		got = wind_gunzip(plain, plainlen, raw, hit->osize);
		memset(plain, 0, plainlen);
		free(plain);
		if (got < 0) {
			printf("[+] 内置解压失败 (rc=%ld)\n", got);
			free(raw);
			return WPE_IO;
		}
		if ((unsigned int)got != hit->osize) {
			printf("[+] 解压后大小不符: %ld / %u\n", got, hit->osize);
			free(raw);
			return WPE_IO;
		}
		plain = raw;
		plainlen = (size_t)got;
	}

	/* 到这里 plain 才是最终要 insmod 的 .ko，必须是 AArch64 ELF */
	if (plainlen < 64 || memcmp(plain, "\177ELF", 4) != 0) {
		unsigned int a = plainlen > 0 ? plain[0] : 0;
		unsigned int b = plainlen > 1 ? plain[1] : 0;
		unsigned int c = plainlen > 2 ? plain[2] : 0;
		unsigned int d = plainlen > 3 ? plain[3] : 0;

		printf("\033[31m[+]\033[0m 解出来不是 ELF: 头 %02x %02x %02x %02x, %zu 字节\n",
		       a, b, c, d, plainlen);
		memset(plain, 0, plainlen);
		free(plain);
		return WPE_BAD_SIZE;
	}
	{
		unsigned int mach = (unsigned int)plain[18] | ((unsigned int)plain[19] << 8);

		if (mach != 0xb7)
			printf("\033[33m[+]\033[0m e_machine=0x%x, 期望 0xb7 (AArch64)\n", mach);
	}

	plain = fix_vermagic(plain, &plainlen, release);
	if (!plain)
		return WPE_IO;

	fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if (fd < 0) {
		printf("[+] 写 %s 失败: %s\n", dest, strerror(errno));
		memset(plain, 0, plainlen);
		free(plain);
		return WPE_IO;
	}
	w = write(fd, plain, plainlen);
	close(fd);
	memset(plain, 0, plainlen);
	free(plain);

	if (w != (ssize_t)plainlen) {
		printf("[+] 写入不完整: %zd / %zu\n", w, plainlen);
		return WPE_IO;
	}

	printf("\033[36m[+]\033[0m 载荷 \033[32m%s\033[0m → %s (%zu 字节)\n",
	       hit->kver, dest, plainlen);
	return rc;
}

/*
 * 内核符号地址获取（刷入前自动准备）
 *
 * 背景：kptr_restrict=2 时 /proc/kallsyms 里的地址恒为 0，模块内部又
 * 不能用 kprobe 解析（往内核文本写 BRK，一调用就重启），也不能用
 * kallsyms_on_each_symbol（弱符号产生 GOT 重定位，加载器不支持 311）。
 * 所以改由刷入器在这里读地址，再作为 sct_addr / ioctl_addr 传给模块。
 */
void wind_kptr_unrestrict(void)
{
	int fd = open("/proc/sys/kernel/kptr_restrict", O_WRONLY);

	if (fd >= 0) {
		if (write(fd, "0", 1) < 0) { /* 只读时忽略 */ }
		close(fd);
	}
}

int wind_kptr_read(void)
{
	char b[16] = {0};
	int fd = open("/proc/sys/kernel/kptr_restrict", O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, b, sizeof(b) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	return atoi(b);
}

unsigned long wind_ksym_addr(const char *name)
{
	FILE *f;
	char line[256], sym[160];
	char type;
	unsigned long addr;

	if (!name || !*name)
		return 0;
	f = fopen("/proc/kallsyms", "r");
	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%lx %c %159s", &addr, &type, sym) != 3)
			continue;
		if (strcmp(sym, name) != 0)
			continue;
		fclose(f);
		return addr;
	}
	fclose(f);
	return 0;
}
