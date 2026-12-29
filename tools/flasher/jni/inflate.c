#include <string.h>
#include "inflate.h"

/* 紧凑 DEFLATE 解码器（RFC1951），只依赖内存，不调用任何外部工具 */

#define MAXBITS  15
#define MAXLCODES 286
#define MAXDCODES 30
#define MAXCODES (MAXLCODES + MAXDCODES)
#define FIXLCODES 288

struct state {
	const unsigned char *in;
	size_t inlen, incnt;
	unsigned long bitbuf;
	int bitcnt;
	unsigned char *out;
	size_t outlen, outcap;
	int err;
};

struct huffman {
	short count[MAXBITS + 1];
	short symbol[FIXLCODES];
};

static int bits(struct state *s, int need)
{
	unsigned long val = s->bitbuf;
	while (s->bitcnt < need) {
		if (s->incnt == s->inlen) {
			s->err = 1;
			return 0;
		}
		val |= (unsigned long)s->in[s->incnt++] << s->bitcnt;
		s->bitcnt += 8;
	}
	s->bitbuf = val >> need;
	s->bitcnt -= need;
	return (int)(val & ((1UL << need) - 1));
}

static int stored(struct state *s)
{
	unsigned int len, nlen;

	s->bitbuf = 0;
	s->bitcnt = 0;
	if (s->incnt + 4 > s->inlen)
		return -1;
	len = s->in[s->incnt] | (s->in[s->incnt + 1] << 8);
	nlen = s->in[s->incnt + 2] | (s->in[s->incnt + 3] << 8);
	s->incnt += 4;
	if (len != (~nlen & 0xffff))
		return -1;
	if (s->incnt + len > s->inlen)
		return -1;
	if (s->outlen + len > s->outcap)
		return -1;
	memcpy(s->out + s->outlen, s->in + s->incnt, len);
	s->outlen += len;
	s->incnt += len;
	return 0;
}

static int decode(struct state *s, const struct huffman *h)
{
	int len, code, first, count, index;

	code = first = index = 0;
	for (len = 1; len <= MAXBITS; len++) {
		code |= bits(s, 1);
		if (s->err)
			return -1;
		count = h->count[len];
		if (code - count < first)
			return h->symbol[index + (code - first)];
		index += count;
		first += count;
		first <<= 1;
		code <<= 1;
	}
	return -10; /* 码表不完整 */
}

static int construct(struct huffman *h, const short *length, int n)
{
	int symbol, len, left;
	short offs[MAXBITS + 1];

	for (len = 0; len <= MAXBITS; len++)
		h->count[len] = 0;
	for (symbol = 0; symbol < n; symbol++)
		h->count[length[symbol]]++;
	if (h->count[0] == n)
		return 0;
	left = 1;
	for (len = 1; len <= MAXBITS; len++) {
		left <<= 1;
		left -= h->count[len];
		if (left < 0)
			return left;
	}
	offs[1] = 0;
	for (len = 1; len < MAXBITS; len++)
		offs[len + 1] = offs[len] + h->count[len];
	for (symbol = 0; symbol < n; symbol++) {
		if (length[symbol] != 0)
			h->symbol[offs[length[symbol]]++] = (short)symbol;
	}
	return left;
}

static int codes(struct state *s, const struct huffman *lencode,
		 const struct huffman *distcode)
{
	static const short lbase[29] = {
		3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,
		131,163,195,227,258 };
	static const short lext[29] = {
		0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
	static const short dbase[30] = {
		1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,
		1537,2049,3073,4097,6145,8193,12289,16385,24577 };
	static const short dext[30] = {
		0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
	int symbol, len;
	unsigned int dist;

	do {
		symbol = decode(s, lencode);
		if (symbol < 0)
			return symbol;
		if (symbol < 256) {
			if (s->outlen >= s->outcap)
				return -1;
			s->out[s->outlen++] = (unsigned char)symbol;
		} else if (symbol > 256) {
			symbol -= 257;
			if (symbol >= 29)
				return -1;
			len = lbase[symbol] + bits(s, lext[symbol]);
			if (s->err)
				return -1;
			symbol = decode(s, distcode);
			if (symbol < 0 || symbol >= 30)
				return -1;
			dist = (unsigned int)dbase[symbol] + (unsigned int)bits(s, dext[symbol]);
			if (s->err)
				return -1;
			if (dist > s->outlen)
				return -1;
			if (s->outlen + (size_t)len > s->outcap)
				return -1;
			while (len--) {
				s->out[s->outlen] = s->out[s->outlen - dist];
				s->outlen++;
			}
		}
	} while (symbol != 256);
	return 0;
}

static int fixed(struct state *s)
{
	static int virgin = 1;
	static struct huffman lencode, distcode;

	if (virgin) {
		short lengths[FIXLCODES];

		for (int i = 0; i < 144; i++) lengths[i] = 8;
		for (int i = 144; i < 256; i++) lengths[i] = 9;
		for (int i = 256; i < 280; i++) lengths[i] = 7;
		for (int i = 280; i < 288; i++) lengths[i] = 8;
		construct(&lencode, lengths, FIXLCODES);
		for (int i = 0; i < MAXDCODES; i++) lengths[i] = 5;
		construct(&distcode, lengths, MAXDCODES);
		virgin = 0;
	}
	return codes(s, &lencode, &distcode);
}

static int dynamic(struct state *s)
{
	int nlen, ndist, ncode, index, err;
	short lengths[MAXCODES];
	struct huffman lencode, distcode;
	static const short order[19] = {
		16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };

	nlen = bits(s, 5) + 257;
	ndist = bits(s, 5) + 1;
	ncode = bits(s, 4) + 4;
	if (s->err || nlen > MAXLCODES || ndist > MAXDCODES)
		return -1;

	for (index = 0; index < ncode; index++)
		lengths[order[index]] = (short)bits(s, 3);
	for (; index < 19; index++)
		lengths[order[index]] = 0;
	if (s->err)
		return -1;
	err = construct(&lencode, lengths, 19);
	if (err != 0)
		return -1;

	index = 0;
	while (index < nlen + ndist) {
		int symbol = decode(s, &lencode);
		int len;

		if (symbol < 0)
			return -1;
		if (symbol < 16) {
			lengths[index++] = (short)symbol;
		} else {
			len = 0;
			if (symbol == 16) {
				if (index == 0)
					return -1;
				len = lengths[index - 1];
				symbol = 3 + bits(s, 2);
			} else if (symbol == 17) {
				symbol = 3 + bits(s, 3);
			} else {
				symbol = 11 + bits(s, 7);
			}
			if (s->err || index + symbol > nlen + ndist)
				return -1;
			while (symbol--)
				lengths[index++] = (short)len;
		}
	}
	if (lengths[256] == 0)
		return -1;
	err = construct(&lencode, lengths, nlen);
	if (err && (err < 0 || nlen != lencode.count[0] + lencode.count[1]))
		return -1;
	err = construct(&distcode, lengths + nlen, ndist);
	if (err && (err < 0 || ndist != distcode.count[0] + distcode.count[1]))
		return -1;
	return codes(s, &lencode, &distcode);
}

long wind_gunzip(const unsigned char *in, size_t inlen,
                 unsigned char *out, size_t outcap)
{
	struct state s;
	size_t pos = 0;
	int last, type;

	if (!in || inlen < 18 || !out)
		return -1;
	if (in[0] != 0x1f || in[1] != 0x8b || in[2] != 8)
		return -1;
	/* 跳过 gzip 头：magic(2) cm(1) flg(1) mtime(4) xfl(1) os(1) */
	pos = 10;
	if (in[3] & 0x04) {            /* FEXTRA */
		if (pos + 2 > inlen)
			return -1;
		pos += 2 + (size_t)(in[pos] | (in[pos + 1] << 8));
	}
	if (in[3] & 0x08) {            /* FNAME */
		while (pos < inlen && in[pos] != 0)
			pos++;
		pos++;
	}
	if (in[3] & 0x10) {            /* FCOMMENT */
		while (pos < inlen && in[pos] != 0)
			pos++;
		pos++;
	}
	if (in[3] & 0x02)              /* FHCRC */
		pos += 2;
	if (pos >= inlen)
		return -1;

	memset(&s, 0, sizeof(s));
	s.in = in + pos;
	s.inlen = inlen - pos;
	s.out = out;
	s.outcap = outcap;
	s.err = 0;

	do {
		last = bits(&s, 1);
		type = bits(&s, 2);
		if (s.err)
			return -1;
		if (type == 0) {
			if (stored(&s) != 0)
				return -1;
		} else if (type == 1) {
			if (fixed(&s) != 0)
				return -1;
		} else if (type == 2) {
			if (dynamic(&s) != 0)
				return -1;
		} else {
			return -1;
		}
	} while (!last);

	return (long)s.outlen;
}
