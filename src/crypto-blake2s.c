#include <stddef.h>
#include <stdint.h>

#include "crypto-common.h"
#include "crypto-blake2s.h"


static const uint32_t BLAKE2S_IV[8] = {
	0x6A09E667,
	0xBB67AE85,
	0x3C6EF372,
	0xA54FF53A,
	0x510E527F,
	0x9B05688C,
	0x1F83D9AB,
	0x5BE0CD19
};

// RFC § 3.1 Mixing Function G
static CRYPTO_ALWAYS_INLINE void blake2s_mix(uint32_t v[16], uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t y) {
	v[a] = v[a] + v[b] + x;
	v[d] = crypto_rotr32(v[d] ^ v[a], 16);
	v[c] = v[c] + v[d];
	v[b] = crypto_rotr32(v[b] ^ v[c], 12);
	v[a] = v[a] + v[b] + y;
	v[d] = crypto_rotr32(v[d] ^ v[a], 8);
	v[c] = v[c] + v[d];
	v[b] = crypto_rotr32(v[b] ^ v[c], 7);
}

// RFC § 3.2 Compression Function F
static void blake2s_compress(blake2s_ctx_t* ctx, bool last) {
	const uint8_t sigma[10][16] = {
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
		{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
		{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
		{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
		{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
		{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
		{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
		{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
		{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}
	};
	uint32_t v[16]; // Work vector
	uint32_t m[16]; // Message vector

	for (int i = 0; i < 8; i++) {
		v[i] = ctx->chained_state[i];
		v[i + 8] = BLAKE2S_IV[i];
	}

	v[12] ^= ctx->size_counter[0];
	v[13] ^= ctx->size_counter[1];

	if (last)
		v[14] = ~v[14];

	for (int i = 0; i < 16; i++)
		m[i] = crypto_rd32le(&ctx->src_buffer[4 * i]);

	for (int i = 0; i < 10; i++) {
		// clang-format off
		blake2s_mix(v, 0, 4, 8,  12, m[sigma[i][ 0]], m[sigma[i][ 1]]);
		blake2s_mix(v, 1, 5, 9,  13, m[sigma[i][ 2]], m[sigma[i][ 3]]);
		blake2s_mix(v, 2, 6, 10, 14, m[sigma[i][ 4]], m[sigma[i][ 5]]);
		blake2s_mix(v, 3, 7, 11, 15, m[sigma[i][ 6]], m[sigma[i][ 7]]);
		blake2s_mix(v, 0, 5, 10, 15, m[sigma[i][ 8]], m[sigma[i][ 9]]);
		blake2s_mix(v, 1, 6, 11, 12, m[sigma[i][10]], m[sigma[i][11]]);
		blake2s_mix(v, 2, 7, 8,  13, m[sigma[i][12]], m[sigma[i][13]]);
		blake2s_mix(v, 3, 4, 9,  14, m[sigma[i][14]], m[sigma[i][15]]);
		// clang-format on
	}

	for (int i = 0; i < 8; ++i)
		ctx->chained_state[i] ^= v[i] ^ v[i + 8];
}

bool blake2s_init(blake2s_ctx_t* ctx, size_t hash_size, const void* key_data, size_t key_size) {
	if (hash_size == 0 || hash_size > 32 || key_size > 32)
		return false;

	for (size_t i = 0; i < 8; i++)
		ctx->chained_state[i] = BLAKE2S_IV[i];

	ctx->chained_state[0] ^= 0x01010000 ^ (key_size << 8) ^ hash_size;

	ctx->size_counter[0] = 0;
	ctx->size_counter[1] = 0;
	ctx->src_index = 0;
	ctx->hash_size = hash_size;

	for (size_t i = key_size; i < 64; i++)
		ctx->src_buffer[i] = 0;

	if (key_size > 0) {
		blake2s_process(ctx, key_data, key_size);
		ctx->src_index = 64;
	}

	return true;
}

void blake2s_process(blake2s_ctx_t* ctx, const void* msg_data, size_t msg_size) {
	for (size_t i = 0; i < msg_size; i++) {
		if (ctx->src_index == 64) {
			ctx->size_counter[0] += ctx->src_index;

			if (ctx->size_counter[0] < ctx->src_index)
				ctx->size_counter[1]++;

			blake2s_compress(ctx, false);

			ctx->src_index = 0;
		}
		ctx->src_buffer[ctx->src_index++] = ((const uint8_t*)msg_data)[i];
	}
}

void blake2s_finalize(blake2s_ctx_t* ctx, void* out) {
	ctx->size_counter[0] += ctx->src_index;
	if (ctx->size_counter[0] < ctx->src_index)
		ctx->size_counter[1]++;

	while (ctx->src_index < 64)
		ctx->src_buffer[ctx->src_index++] = 0;

	blake2s_compress(ctx, true);

	for (size_t i = 0; i < ctx->hash_size; i++)
		((uint8_t*)out)[i] = (ctx->chained_state[i >> 2] >> (8 * (i & 3))) & 0xFF;

	crypto_zero(ctx->src_buffer, sizeof(ctx->src_buffer));
}

bool blake2s_quick(void* out, size_t outlen, const void* key_data, size_t key_size, const void* msg_data, size_t msg_size) {
	blake2s_ctx_t ctx;

	if (!blake2s_init(&ctx, outlen, key_data, key_size))
		return false;

	blake2s_process(&ctx, msg_data, msg_size);
	blake2s_finalize(&ctx, out);

	return true;
}
