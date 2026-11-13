#ifndef _INC_ESP32_SCANNER_INTERNET_CHECKSUM
#define _INC_ESP32_SCANNER_INTERNET_CHECKSUM

#include <stdint.h>

typedef struct {
	uint32_t x[4];
} xorshift128_state_t;


uint32_t xorshift128(xorshift128_state_t* state);


typedef struct {
	uint32_t x[5];
	uint32_t counter;
} xorwow_state_t;

uint32_t xorwow(xorwow_state_t* state);


inline uint32_t xorshift32(uint32_t x) {
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	return x;
}

#endif