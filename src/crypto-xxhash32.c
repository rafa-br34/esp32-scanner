#include <stddef.h>
#include <stdint.h>
#include <assert.h>
#include <string.h>

#include "crypto-xxhash32.h"

static const uint32_t PRIME32_1 = 0x9E3779B1U;
static const uint32_t PRIME32_2 = 0x85EBCA77U;
static const uint32_t PRIME32_3 = 0xC2B2AE3DU;
static const uint32_t PRIME32_4 = 0x27D4EB2FU;
static const uint32_t PRIME32_5 = 0x165667B1U;


static inline uint32_t rotl(uint32_t x, uint8_t bits) {
	return (x << bits) | (x >> (32 - bits));
}

static inline void xxhash32_round(uint32_t* acc, uint32_t lane) {
	*acc = *acc + (lane * PRIME32_2);
	*acc = rotl(*acc, 13);
	*acc = *acc * PRIME32_1;
}

static inline uint32_t read8le(const uint8_t* addr, size_t offset) {
	return *(addr + offset);
}

static inline uint32_t read32le(const uint8_t* addr, size_t offset) {
	uint32_t value;
	// NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memcpy(&value, ((uint8_t*)addr) + offset, sizeof(value));
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	value = __builtin_bswap32(value);
#endif
	return value;
}

uint32_t xxhash32_digest(const void* msg_data, size_t msg_size, uint32_t seed) {
	uint32_t acc1 = seed + PRIME32_1 + PRIME32_2;
	uint32_t acc2 = seed + PRIME32_2;
	uint32_t acc3 = seed + 0;
	uint32_t acc4 = seed - PRIME32_1;

	uint32_t acc;
	size_t msg_pointer = 0;

	if (msg_size >= 16) {
		while (msg_pointer + 16 <= msg_size) {
			xxhash32_round(&acc1, read32le(msg_data, msg_pointer + 0));
			xxhash32_round(&acc2, read32le(msg_data, msg_pointer + 4));
			xxhash32_round(&acc3, read32le(msg_data, msg_pointer + 8));
			xxhash32_round(&acc4, read32le(msg_data, msg_pointer + 12));

			msg_pointer += 16;
		};

		acc = rotl(acc1, 1) + rotl(acc2, 7) + rotl(acc3, 12) + rotl(acc4, 18);
	}
	else
		acc = seed + PRIME32_5;

	acc = acc + (uint32_t)msg_size;

	while (msg_pointer + 4 <= msg_size) {
		uint32_t lane = read32le(msg_data, msg_pointer);

		acc = acc + lane * PRIME32_3;
		acc = rotl(acc, 17) * PRIME32_4;
		msg_pointer += 4;
	}

	while (msg_pointer < msg_size) {
		uint32_t lane = read8le(msg_data, msg_pointer);

		acc = acc + lane * PRIME32_5;
		acc = rotl(acc, 11) * PRIME32_1;
		msg_pointer++;
	}

	acc = acc ^ (acc >> 15);
	acc = acc * PRIME32_2;
	acc = acc ^ (acc >> 13);
	acc = acc * PRIME32_3;
	acc = acc ^ (acc >> 16);

	return acc;
}