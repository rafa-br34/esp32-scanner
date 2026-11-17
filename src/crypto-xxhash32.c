#include <stddef.h>
#include <stdint.h>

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

static inline __attribute__((always_inline)) uint32_t read32le_unaligned(const uint8_t* p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

typedef uint32_t __attribute__((may_alias)) xxh_u32_alias;

static inline __attribute__((always_inline)) uint32_t read32le_aligned(const uint8_t* p) {
	uint32_t value = *(const xxh_u32_alias*)__builtin_assume_aligned(p, 4);

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	value = __builtin_bswap32(value);
#endif
	return value;
}

static inline __attribute__((always_inline)) uint32_t read32le(const uint8_t* p, const uint_fast8_t aligned) {
	return aligned ? read32le_aligned(p) : read32le_unaligned(p);
}


static inline __attribute__((always_inline)) uint32_t digest_impl(
	const uint8_t* msg_data,
	size_t msg_size,
	uint32_t seed,
	const int aligned
) {
	uint32_t acc1 = seed + PRIME32_1 + PRIME32_2;
	uint32_t acc2 = seed + PRIME32_2;
	uint32_t acc3 = seed + 0;
	uint32_t acc4 = seed - PRIME32_1;

	uint32_t acc;
	size_t msg_pointer = 0;

	// Parse 16-byte chunks
	if (msg_size >= 16) {
		while (msg_pointer + 16 <= msg_size) {
			xxhash32_round(&acc1, read32le(msg_data + msg_pointer + 0, aligned));
			xxhash32_round(&acc2, read32le(msg_data + msg_pointer + 4, aligned));
			xxhash32_round(&acc3, read32le(msg_data + msg_pointer + 8, aligned));
			xxhash32_round(&acc4, read32le(msg_data + msg_pointer + 12, aligned));

			msg_pointer += 16;
		};

		acc = rotl(acc1, 1) + rotl(acc2, 7) + rotl(acc3, 12) + rotl(acc4, 18);
	}
	else
		acc = seed + PRIME32_5;

	acc = acc + (uint32_t)msg_size;

	// Parse 4-byte chunks
	while (msg_pointer + 4 <= msg_size) {
		uint32_t lane = read32le(msg_data + msg_pointer, aligned);

		acc = acc + lane * PRIME32_3;
		acc = rotl(acc, 17) * PRIME32_4;
		msg_pointer += 4;
	}

	// Parse remaining bytes
	while (msg_pointer < msg_size) {
		uint32_t lane = msg_data[msg_pointer];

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


uint32_t xxhash32_digest(const void* msg_data, size_t msg_size, uint32_t seed) {
	const uint8_t* msg = (const uint8_t*)msg_data;

	// Run aligned impl if we can
	if (((uintptr_t)msg & 3u) == 0u)
		return digest_impl(msg, msg_size, seed, 1);

	return digest_impl(msg, msg_size, seed, 0);
}
