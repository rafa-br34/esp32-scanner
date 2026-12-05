#include "crypto-xxhash32.h"
#include "crypto-common.h"

#include <stddef.h>
#include <stdint.h>


static const uint32_t PRIME32_1 = 0x9E3779B1U;
static const uint32_t PRIME32_2 = 0x85EBCA77U;
static const uint32_t PRIME32_3 = 0xC2B2AE3DU;
static const uint32_t PRIME32_4 = 0x27D4EB2FU;
static const uint32_t PRIME32_5 = 0x165667B1U;

static inline void xxhash32_round(uint32_t* acc, uint32_t lane) {
	*acc = *acc + (lane * PRIME32_2);
	*acc = rotl(*acc, 13);
	*acc = *acc * PRIME32_1;
}

CRYPTO_ALWAYS_INLINE uint32_t digest_impl(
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
			xxhash32_round(&acc1, crypto_rd32le_optalign(msg_data + msg_pointer + 0, aligned));
			xxhash32_round(&acc2, crypto_rd32le_optalign(msg_data + msg_pointer + 4, aligned));
			xxhash32_round(&acc3, crypto_rd32le_optalign(msg_data + msg_pointer + 8, aligned));
			xxhash32_round(&acc4, crypto_rd32le_optalign(msg_data + msg_pointer + 12, aligned));

			msg_pointer += 16;
		};

		acc = crypto_rotl32(acc1, 1) +
			  crypto_rotl32(acc2, 7) +
			  crypto_rotl32(acc3, 12) +
			  crypto_rotl32(acc4, 18);
	}
	else
		acc = seed + PRIME32_5;

	acc = acc + (uint32_t)msg_size;

	// Parse 4-byte chunks
	while (msg_pointer + 4 <= msg_size) {
		uint32_t lane = read32le(msg_data + msg_pointer, aligned);

		acc = acc + lane * PRIME32_3;
		acc = crypto_rotl32(acc, 17) * PRIME32_4;
		msg_pointer += 4;
	}

	// Parse remaining bytes
	while (msg_pointer < msg_size) {
		uint32_t lane = msg_data[msg_pointer];

		acc = acc + lane * PRIME32_5;
		acc = crypto_rotl32(acc, 11) * PRIME32_1;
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

	if (CRYPTO_ALIGNED(msg))
		return digest_impl(msg, msg_size, seed, 1);

	return digest_impl(msg, msg_size, seed, 0);
}
