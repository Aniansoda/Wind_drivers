#ifndef _WIND_INFLATE_H_
#define _WIND_INFLATE_H_
#include <stddef.h>
/* 解 gzip 容器（自动跳过头部与尾部），成功返回解压字节数，失败返回 -1 */
long wind_gunzip(const unsigned char *in, size_t inlen,
                 unsigned char *out, size_t outcap);
#endif
