#include "crypto-xchacha20-poly1305.h"

#include <stddef.h>
#include <stdint.h>

#define CHACHA20_BLOCK_SIZE    64
#define CHACHA20_DOUBLE_ROUNDS 10
#define POLY1305_BLOCK_SIZE    16
#define POLY1305_KEY_SIZE      32

// RFC 8439 caps a message at (2^32 - 1) blocks of 64 bytes
#define CHACHA20_MAX_MESSAGE_SIZE ((uint64_t)0xFFFFFFFFU * CHACHA20_BLOCK_SIZE)

#if defined(__GNUC__) || defined(__clang__)
	#define CHACHA20_INLINE static inline __attribute__((always_inline))
#else
	#define CHACHA20_INLINE static inline
#endif


CHACHA20_INLINE uint32_t load32le(const uint8_t* data) {
	return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

CHACHA20_INLINE void store32le(uint8_t* data, uint32_t value) {
	data[0] = (uint8_t)value;
	data[1] = (uint8_t)(value >> 8);
	data[2] = (uint8_t)(value >> 16);
	data[3] = (uint8_t)(value >> 24);
}

CHACHA20_INLINE void store64le(uint8_t* data, uint64_t value) {
	store32le(data + 0, (uint32_t)value);
	store32le(data + 4, (uint32_t)(value >> 32));
}

static void wipe(void* data, size_t size) {
	volatile uint8_t* bytes = (volatile uint8_t*)data;

	while (size > 0) {
		*bytes++ = 0;
		size--;
	}
}


//
// ChaCha20
//

CHACHA20_INLINE uint32_t rotl32(uint32_t value, unsigned int shift) {
	return (value << shift) | (value >> (32 - shift));
}

CHACHA20_INLINE void chacha20_quarter_round(uint32_t x[16], size_t a, size_t b, size_t c, size_t d) {
	x[a] += x[b];
	x[d] = rotl32(x[d] ^ x[a], 16);
	x[c] += x[d];
	x[b] = rotl32(x[b] ^ x[c], 12);
	x[a] += x[b];
	x[d] = rotl32(x[d] ^ x[a], 8);
	x[c] += x[d];
	x[b] = rotl32(x[b] ^ x[c], 7);
}

static void chacha20_rounds(uint32_t x[16]) {
	for (unsigned int i = 0; i < CHACHA20_DOUBLE_ROUNDS; i++) {
		chacha20_quarter_round(x, 0, 4, 8, 12);
		chacha20_quarter_round(x, 1, 5, 9, 13);
		chacha20_quarter_round(x, 2, 6, 10, 14);
		chacha20_quarter_round(x, 3, 7, 11, 15);
		chacha20_quarter_round(x, 0, 5, 10, 15);
		chacha20_quarter_round(x, 1, 6, 11, 12);
		chacha20_quarter_round(x, 2, 7, 8, 13);
		chacha20_quarter_round(x, 3, 4, 9, 14);
	}
}

// Constants and key; the caller fills in the counter and nonce words
static void chacha20_init(uint32_t state[16], const uint8_t key[XCHACHA20_POLY1305_KEY_SIZE]) {
	static const uint32_t constants[4] = {0x61707865U, 0x3320646EU, 0x79622D32U, 0x6B206574U};

	for (size_t i = 0; i < 4; i++)
		state[i] = constants[i];

	for (size_t i = 0; i < 8; i++)
		state[4 + i] = load32le(key + 4 * i);
}

// Four zero bytes, then the last 8 nonce bytes, make the RFC 8439 nonce
static void chacha20_init_ietf(uint32_t state[16], const uint8_t key[XCHACHA20_POLY1305_KEY_SIZE], const uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE]) {
	chacha20_init(state, key);

	state[12] = 0;
	state[13] = 0;
	state[14] = load32le(nonce + 16);
	state[15] = load32le(nonce + 20);
}

// Writes one 64-byte keystream block without touching the counter
static void chacha20_block(uint8_t keystream[CHACHA20_BLOCK_SIZE], const uint32_t state[16]) {
	uint32_t x[16];

	for (size_t i = 0; i < 16; i++)
		x[i] = state[i];

	chacha20_rounds(x);

	for (size_t i = 0; i < 16; i++)
		store32le(keystream + 4 * i, x[i] + state[i]);
}

// XORs size bytes with the keystream from the block counter in state[12] and advances it. Out and in can be the same buffer
static void chacha20_xor(uint8_t* out, const uint8_t* in, size_t size, uint32_t state[16]) {
	uint8_t keystream[CHACHA20_BLOCK_SIZE];

	while (size > 0) {
		size_t take = size < CHACHA20_BLOCK_SIZE ? size : CHACHA20_BLOCK_SIZE;

		chacha20_block(keystream, state);

		for (size_t i = 0; i < take; i++)
			out[i] = (uint8_t)(in[i] ^ keystream[i]);

		in += take;
		out += take;
		size -= take;
		state[12]++;
	}
}


//
// HChaCha20
//

static void hchacha20(
	uint8_t subkey[XCHACHA20_POLY1305_KEY_SIZE],
	const uint8_t key[XCHACHA20_POLY1305_KEY_SIZE],
	const uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE]
) {
	uint32_t x[16];

	chacha20_init(x, key);

	for (size_t i = 0; i < 4; i++)
		x[12 + i] = load32le(nonce + 4 * i);

	chacha20_rounds(x);

	for (size_t i = 0; i < 4; i++) {
		store32le(subkey + 4 * i, x[i]);
		store32le(subkey + 16 + 4 * i, x[12 + i]);
	}

	wipe(x, sizeof(x));
}


//
// Poly1305
//

typedef struct {
	uint32_t r[5];   // the clamped one-time key
	uint32_t h[5];   // the accumulator
	uint32_t pad[4]; // the addend, as four little-endian words
} poly1305_state_t;

static void poly1305_init(poly1305_state_t* state, const uint8_t key[POLY1305_KEY_SIZE]) {
	// r is clamped: the top four bits of every word and the low two bits of
	// the last one are cleared
	state->r[0] = load32le(key + 0) & 0x3FFFFFFU;
	state->r[1] = (load32le(key + 3) >> 2) & 0x3FFFF03U;
	state->r[2] = (load32le(key + 6) >> 4) & 0x3FFC0FFU;
	state->r[3] = (load32le(key + 9) >> 6) & 0x3F03FFFU;
	state->r[4] = (load32le(key + 12) >> 8) & 0x00FFFFFU;

	state->pad[0] = load32le(key + 16);
	state->pad[1] = load32le(key + 20);
	state->pad[2] = load32le(key + 24);
	state->pad[3] = load32le(key + 28);

	for (size_t i = 0; i < 5; i++)
		state->h[i] = 0;
}

static void poly1305_blocks(poly1305_state_t* state, const uint8_t* data, size_t size) {
	const uint32_t hibit = 1U << 24;
	uint32_t r0 = state->r[0];
	uint32_t r1 = state->r[1];
	uint32_t r2 = state->r[2];
	uint32_t r3 = state->r[3];
	uint32_t r4 = state->r[4];
	uint32_t s1 = r1 * 5;
	uint32_t s2 = r2 * 5;
	uint32_t s3 = r3 * 5;
	uint32_t s4 = r4 * 5;
	uint32_t h0 = state->h[0];
	uint32_t h1 = state->h[1];
	uint32_t h2 = state->h[2];
	uint32_t h3 = state->h[3];
	uint32_t h4 = state->h[4];

	while (size >= POLY1305_BLOCK_SIZE) {
		uint64_t d0;
		uint64_t d1;
		uint64_t d2;
		uint64_t d3;
		uint64_t d4;

		h0 += load32le(data + 0) & 0x3FFFFFFU;
		h1 += (load32le(data + 3) >> 2) & 0x3FFFFFFU;
		h2 += (load32le(data + 6) >> 4) & 0x3FFFFFFU;
		h3 += (load32le(data + 9) >> 6) & 0x3FFFFFFU;
		h4 += (load32le(data + 12) >> 8) | hibit;

		d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
		d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
		d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
		d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
		d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

		h0 = (uint32_t)d0 & 0x3FFFFFFU;
		d1 += d0 >> 26;
		h1 = (uint32_t)d1 & 0x3FFFFFFU;
		d2 += d1 >> 26;
		h2 = (uint32_t)d2 & 0x3FFFFFFU;
		d3 += d2 >> 26;
		h3 = (uint32_t)d3 & 0x3FFFFFFU;
		d4 += d3 >> 26;
		h4 = (uint32_t)d4 & 0x3FFFFFFU;
		h0 += (uint32_t)(d4 >> 26) * 5;
		h1 += h0 >> 26;
		h0 &= 0x3FFFFFFU;

		data += POLY1305_BLOCK_SIZE;
		size -= POLY1305_BLOCK_SIZE;
	}

	state->h[0] = h0;
	state->h[1] = h1;
	state->h[2] = h2;
	state->h[3] = h3;
	state->h[4] = h4;
}

static void poly1305_update(poly1305_state_t* state, const void* data, size_t size) {
	const uint8_t* bytes = (const uint8_t*)data;
	size_t full_size = size - (size % POLY1305_BLOCK_SIZE);

	if (full_size > 0)
		poly1305_blocks(state, bytes, full_size);

	if (full_size < size) {
		uint8_t block[POLY1305_BLOCK_SIZE] = {0};

		for (size_t i = full_size; i < size; i++)
			block[i - full_size] = bytes[i];

		poly1305_blocks(state, block, sizeof(block));
	}
}

static void poly1305_finish(poly1305_state_t* state, uint8_t tag[XCHACHA20_POLY1305_TAG_SIZE]) {
	uint32_t h0 = state->h[0];
	uint32_t h1 = state->h[1];
	uint32_t h2 = state->h[2];
	uint32_t h3 = state->h[3];
	uint32_t h4 = state->h[4];
	uint32_t carry;

	carry = h1 >> 26;
	h1 &= 0x3FFFFFFU;
	h2 += carry;
	carry = h2 >> 26;
	h2 &= 0x3FFFFFFU;
	h3 += carry;
	carry = h3 >> 26;
	h3 &= 0x3FFFFFFU;
	h4 += carry;
	carry = h4 >> 26;
	h4 &= 0x3FFFFFFU;
	h0 += carry * 5;
	carry = h0 >> 26;
	h0 &= 0x3FFFFFFU;
	h1 += carry;

	uint32_t g0 = h0 + 5;
	uint32_t g1 = h1 + (g0 >> 26);
	uint32_t g2 = h2 + (g1 >> 26);
	uint32_t g3 = h3 + (g2 >> 26);
	uint32_t g4 = h4 + (g3 >> 26);
	const uint32_t mask = (uint32_t)0 - ((g4 >> 26) & 1U);

	g0 &= 0x3FFFFFFU;
	g1 &= 0x3FFFFFFU;
	g2 &= 0x3FFFFFFU;
	g3 &= 0x3FFFFFFU;
	g4 &= 0x3FFFFFFU;

	h0 = (h0 & ~mask) | (g0 & mask);
	h1 = (h1 & ~mask) | (g1 & mask);
	h2 = (h2 & ~mask) | (g2 & mask);
	h3 = (h3 & ~mask) | (g3 & mask);
	h4 = (h4 & ~mask) | (g4 & mask);

	h0 = h0 | ((h1 & 0x3FU) << 26);
	h1 = (h1 >> 6) | ((h2 & 0xFFFU) << 20);
	h2 = (h2 >> 12) | ((h3 & 0x3FFFFU) << 14);
	h3 = (h3 >> 18) | ((h4 & 0xFFFFFFU) << 8);

	uint64_t f0 = (uint64_t)h0 + state->pad[0];
	uint64_t f1 = (uint64_t)h1 + state->pad[1] + (f0 >> 32);
	uint64_t f2 = (uint64_t)h2 + state->pad[2] + (f1 >> 32);
	uint64_t f3 = (uint64_t)h3 + state->pad[3] + (f2 >> 32);

	store32le(tag + 0, (uint32_t)f0);
	store32le(tag + 4, (uint32_t)f1);
	store32le(tag + 8, (uint32_t)f2);
	store32le(tag + 12, (uint32_t)f3);
}

//
// AEAD
//

static void xchacha20_poly1305_setup(
	uint32_t state[16],
	uint8_t one_time_key[POLY1305_KEY_SIZE],
	const uint8_t key[XCHACHA20_POLY1305_KEY_SIZE],
	const uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE]
) {
	uint8_t subkey[XCHACHA20_POLY1305_KEY_SIZE];
	uint8_t block[CHACHA20_BLOCK_SIZE];

	hchacha20(subkey, key, nonce);
	chacha20_init_ietf(state, subkey, nonce);
	chacha20_block(block, state);

	for (size_t i = 0; i < POLY1305_KEY_SIZE; i++)
		one_time_key[i] = block[i];

	state[12] = 1;

	wipe(subkey, sizeof(subkey));
	wipe(block, sizeof(block));
}

static void xchacha20_poly1305_mac(
	uint8_t tag[XCHACHA20_POLY1305_TAG_SIZE],
	const uint8_t one_time_key[POLY1305_KEY_SIZE],
	const void* aad,
	size_t aad_size,
	const void* cipher,
	size_t cipher_size
) {
	poly1305_state_t state;
	uint8_t lengths[2 * sizeof(uint64_t)];

	poly1305_init(&state, one_time_key);
	poly1305_update(&state, aad, aad_size);
	poly1305_update(&state, cipher, cipher_size);

	store64le(lengths + 0, (uint64_t)aad_size);
	store64le(lengths + 8, (uint64_t)cipher_size);
	poly1305_blocks(&state, lengths, sizeof(lengths));

	poly1305_finish(&state, tag);

	wipe(&state, sizeof(state));
}

static bool xchacha20_poly1305_tag_equal(
	const uint8_t left[XCHACHA20_POLY1305_TAG_SIZE],
	const uint8_t right[XCHACHA20_POLY1305_TAG_SIZE]
) {
	uint32_t difference = 0;

	for (size_t i = 0; i < XCHACHA20_POLY1305_TAG_SIZE; i++)
		difference |= (uint32_t)(left[i] ^ right[i]);

	return difference == 0;
}

static bool xchacha20_poly1305_validate_params(
	const uint8_t* key,
	const uint8_t* nonce,
	const uint8_t* tag,
	const void* aad,
	size_t aad_size,
	const void* message,
	size_t message_size,
	const void* output
) {
	if (key == NULL || nonce == NULL || tag == NULL)
		return false;

	if (aad_size > 0 && aad == NULL)
		return false;

	if (message_size > 0 && (message == NULL || output == NULL))
		return false;

#if SIZE_MAX > UINT32_MAX
	if ((uint64_t)message_size > CHACHA20_MAX_MESSAGE_SIZE)
		return false;
#endif

	return true;
}


bool xchacha20_poly1305_encrypt(
	const uint8_t key[XCHACHA20_POLY1305_KEY_SIZE],
	const uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE],
	const void* aad,
	size_t aad_size,
	const void* plaintext_data,
	size_t plaintext_size,
	uint8_t tag[XCHACHA20_POLY1305_TAG_SIZE],
	void* cipher_out
) {
	uint32_t state[16];
	uint8_t one_time_key[POLY1305_KEY_SIZE];

	if (!xchacha20_poly1305_validate_params(key, nonce, tag, aad, aad_size, plaintext_data, plaintext_size, cipher_out))
		return false;

	xchacha20_poly1305_setup(state, one_time_key, key, nonce);

	chacha20_xor((uint8_t*)cipher_out, (const uint8_t*)plaintext_data, plaintext_size, state);
	xchacha20_poly1305_mac(tag, one_time_key, aad, aad_size, cipher_out, plaintext_size);

	wipe(one_time_key, sizeof(one_time_key));
	wipe(state, sizeof(state));

	return true;
}

bool xchacha20_poly1305_decrypt(
	const uint8_t key[XCHACHA20_POLY1305_KEY_SIZE],
	const uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE],
	const void* aad,
	size_t aad_size,
	const void* cipher,
	size_t cipher_size,
	const uint8_t tag[XCHACHA20_POLY1305_TAG_SIZE],
	void* plaintext_out
) {
	uint32_t state[16];
	uint8_t one_time_key[POLY1305_KEY_SIZE];
	uint8_t expected_tag[XCHACHA20_POLY1305_TAG_SIZE];
	bool is_valid;

	if (!xchacha20_poly1305_validate_params(key, nonce, tag, aad, aad_size, cipher, cipher_size, plaintext_out))
		return false;

	xchacha20_poly1305_setup(state, one_time_key, key, nonce);

	// Verify before touching plaintext_out, so a forged message leaves it intact
	xchacha20_poly1305_mac(expected_tag, one_time_key, aad, aad_size, cipher, cipher_size);
	is_valid = xchacha20_poly1305_tag_equal(expected_tag, tag);

	if (is_valid)
		chacha20_xor((uint8_t*)plaintext_out, (const uint8_t*)cipher, cipher_size, state);

	wipe(one_time_key, sizeof(one_time_key));
	wipe(expected_tag, sizeof(expected_tag));
	wipe(state, sizeof(state));

	return is_valid;
}
