#ifndef _WIND_INFLATE_H_
#define _WIND_INFLATE_H_
#include <stddef.h>
 
long wind_gunzip(const unsigned char *in, size_t inlen,
                 unsigned char *out, size_t outcap);
#endif
