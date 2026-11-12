#ifndef _INC_ESP32_SCANNER_BLACKROCK32
#define _INC_ESP32_SCANNER_BLACKROCK32

#include <stddef.h>
#include <stdint.h>
#include <assert.h>

struct blackrock32 {
	uint32_t limit;
	uint32_t a, b;
	uint32_t seed;
	size_t rounds;
};

void blackrock32_init(struct blackrock32* br, uint32_t limit, uint32_t seed, size_t rounds);
uint32_t blackrock32_shuffle(const struct blackrock32* br, uint32_t m);
uint32_t blackrock32_unshuffle(const struct blackrock32* br, uint32_t m);

#endif