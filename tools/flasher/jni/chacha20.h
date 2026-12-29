#ifndef _CHACHA20_H_
#define _CHACHA20_H_

#include <stddef.h>
#include <stdint.h>

void chacha20_xor(uint8_t *data, size_t len,
		  const uint8_t key[32], const uint8_t nonce[12]);

#endif
