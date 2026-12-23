#include "crypto-common.h"
#include "crypto-xxhash32.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>


static const uint32_t PRIME32_1 = 0x9E3779B1U;
static const uint32_t PRIME32_2 = 0x85EBCA77U;
static const uint32_t PRIME32_3 = 0xC2B2AE3DU;
static const uint32_t PRIME32_4 = 0x27D4EB2FU;
static const uint32_t PRIME32_5 = 0x165667B1U;

static CRYPTO_ALWAYS_INLINE void xxhash32_round(uint32_t* acc, uint32_t lane) {
	*acc = *acc + (lane * PRIME32_2);
	*acc = crypto_rotl32(*acc, 13);
	*acc = *acc * PRIME32_1;
}

// Mixes the four independent lanes into a single accumulator
static CRYPTO_ALWAYS_INLINE uint32_t xxhash32_merge_acc(const uint32_t acc[4]) {
	return crypto_rotl32(acc[0], 1) +
		   crypto_rotl32(acc[1], 7) +
		   crypto_rotl32(acc[2], 12) +
		   crypto_rotl32(acc[3], 18);
}

// Mixes the trailing bytes of a message (never a whole block) and avalanches the accumulator
static CRYPTO_ALWAYS_INLINE uint32_t xxhash32_mix_tail(
	uint32_t acc,
	const uint8_t* msg_data,
	size_t msg_size,
	const uint_fast8_t aligned
) {
	// Parse 4-byte chunks
	while (msg_size >= 4) {
		uint32_t lane = crypto_rd32le_optalign(msg_data, aligned);

		acc = acc + lane * PRIME32_3;
		acc = crypto_rotl32(acc, 17) * PRIME32_4;

		msg_data += 4;
		msg_size -= 4;
	}

	// Parse remaining bytes
	while (msg_size > 0) {
		uint32_t lane = msg_data[0];

		acc = acc + lane * PRIME32_5;
		acc = crypto_rotl32(acc, 11) * PRIME32_1;

		msg_data++;
		msg_size--;
	}

	acc = acc ^ (acc >> 15);
	acc = acc * PRIME32_2;
	acc = acc ^ (acc >> 13);
	acc = acc * PRIME32_3;
	acc = acc ^ (acc >> 16);

	return acc;
}

// Consumes one 16-byte block, advancing all four lanes
static CRYPTO_ALWAYS_INLINE void xxhash32_process_block(uint32_t acc[4], const uint8_t* msg_data, const uint_fast8_t aligned) {
	xxhash32_round(&acc[0], crypto_rd32le_optalign(msg_data + 0, aligned));
	xxhash32_round(&acc[1], crypto_rd32le_optalign(msg_data + 4, aligned));
	xxhash32_round(&acc[2], crypto_rd32le_optalign(msg_data + 8, aligned));
	xxhash32_round(&acc[3], crypto_rd32le_optalign(msg_data + 12, aligned));
}

static CRYPTO_ALWAYS_INLINE uint32_t digest_impl(
	const uint8_t* msg_data,
	size_t msg_size,
	uint32_t seed,
	const uint_fast8_t aligned
) {
	uint32_t acc[4] = {
		seed + PRIME32_1 + PRIME32_2,
		seed + PRIME32_2,
		seed + 0,
		seed - PRIME32_1
	};

	uint32_t digest;
	size_t msg_pointer = 0;

	// Parse 16-byte blocks
	if (msg_size >= 16) {
		while (msg_pointer + 16 <= msg_size) {
			xxhash32_process_block(acc, msg_data + msg_pointer, aligned);

			msg_pointer += 16;
		}

		digest = xxhash32_merge_acc(acc);
	}
	else
		digest = seed + PRIME32_5;

	digest = digest + (uint32_t)msg_size;

	return xxhash32_mix_tail(digest, msg_data + msg_pointer, msg_size - msg_pointer, aligned);
}


bool xxhash32_init(xxhash32_ctx_t* ctx, uint32_t seed) {
	ctx->acc[0] = seed + PRIME32_1 + PRIME32_2;
	ctx->acc[1] = seed + PRIME32_2;
	ctx->acc[2] = seed + 0;
	ctx->acc[3] = seed - PRIME32_1;

	ctx->seed = seed;
	ctx->total_size = 0;
	ctx->src_index = 0;
	ctx->large_len = false;

	return true;
}

void xxhash32_process(xxhash32_ctx_t* ctx, const void* msg_data, size_t msg_size) {
	const uint8_t* msg = (const uint8_t*)msg_data;

	if (msg_size == 0)
		return;

	ctx->total_size += (uint32_t)msg_size;

	if (msg_size >= sizeof(ctx->src_buffer) || ctx->total_size >= sizeof(ctx->src_buffer))
		ctx->large_len = true;

	// Complete the block that the previous call left behind
	if (ctx->src_index > 0) {
		const size_t fill = sizeof(ctx->src_buffer) - ctx->src_index;

		if (msg_size < fill) {
			memcpy(&ctx->src_buffer[ctx->src_index], msg, msg_size); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
			ctx->src_index += msg_size;
			return;
		}

		memcpy(&ctx->src_buffer[ctx->src_index], msg, fill); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		xxhash32_process_block(ctx->acc, ctx->src_buffer, CRYPTO_ALIGNED(ctx->src_buffer));

		msg += fill;
		msg_size -= fill;
		ctx->src_index = 0;
	}

	// Parse 16-byte blocks straight from the caller's buffer
	const uint_fast8_t aligned = CRYPTO_ALIGNED(msg);

	while (msg_size >= sizeof(ctx->src_buffer)) {
		xxhash32_process_block(ctx->acc, msg, aligned);

		msg += sizeof(ctx->src_buffer);
		msg_size -= sizeof(ctx->src_buffer);
	}

	// Keep the tail for the next call, or for xxhash32_finalize()
	if (msg_size > 0) {
		memcpy(ctx->src_buffer, msg, msg_size); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		ctx->src_index = msg_size;
	}
}

uint32_t xxhash32_finalize(xxhash32_ctx_t* ctx) {
	uint32_t digest;

	if (ctx->large_len)
		digest = xxhash32_merge_acc(ctx->acc);
	else
		digest = ctx->seed + PRIME32_5;

	digest = digest + ctx->total_size;

	return xxhash32_mix_tail(digest, ctx->src_buffer, ctx->src_index, CRYPTO_ALIGNED(ctx->src_buffer));
}

uint32_t xxhash32_quick(const void* msg_data, size_t msg_size, uint32_t seed) {
	const uint8_t* msg = (const uint8_t*)msg_data;

	if (CRYPTO_ALIGNED(msg))
		return digest_impl(msg, msg_size, seed, 1);

	return digest_impl(msg, msg_size, seed, 0);
}
