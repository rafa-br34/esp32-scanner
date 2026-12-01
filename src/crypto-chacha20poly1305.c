/*
 * XChaCha20-Poly1305 AEAD with a detached 16-byte tag, built as described in
 * draft-irtf-cfrg-xchacha: HChaCha20 mixes the key and the first 16 bytes of
 * the nonce into a subkey, the remaining 8 nonce bytes become the RFC 8439
 * 96-bit nonce behind four zero bytes, and the ordinary ChaCha20-Poly1305 AEAD
 * then runs with the Poly1305 one-time key taken from block 0 and the message
 * encrypted from block 1.  The 24-byte nonce layout is 16-byte salt || 4-byte
 * counter || 4-byte context; the trailing 32-bit fields are opaque here, they
 * only have to agree between the two ends.
 *
 * Limitations: the message is processed one 64-byte block at a time, so the
 * RFC 8439 ceiling of (2^32 - 1) * 64 bytes is enforced; nothing is allocated
 * and only <string.h> is used beyond the C99 integer types.  A repeated nonce
 * under one key is catastrophic for any ChaCha20-Poly1305 construction, and
 * the caller is responsible for the nonce.  The subkey and the one-time key
 * are wiped from the stack on the way out, but the compiler may keep copies in
 * registers or spill slots.
 */

#include "crypto-chacha20poly1305.h"

#include <string.h>

#define CHACHA20_BLOCK_SIZE 64
#define CHACHA20_ROUNDS     10
#define POLY1305_BLOCK_SIZE 16
#define POLY1305_KEY_SIZE   32

/* RFC 8439 caps a message at (2^32 - 1) blocks of 64 bytes. */
#define CHACHA20_MAX_MESSAGE_SIZE ((uint64_t)0xFFFFFFFFU * CHACHA20_BLOCK_SIZE)


static inline uint32_t rotl32(uint32_t value, unsigned int shift) {
	return (value << shift) | (value >> (32 - shift));
}

#define CHACHA20_QUARTER_ROUND(a, b, c, d) \
	do {                                   \
		(a) += (b);                        \
		(d) ^= (a);                        \
		(d) = rotl32((d), 16);             \
		(c) += (d);                        \
		(b) ^= (c);                        \
		(b) = rotl32((b), 12);             \
		(a) += (b);                        \
		(d) ^= (a);                        \
		(d) = rotl32((d), 8);              \
		(c) += (d);                        \
		(b) ^= (c);                        \
		(b) = rotl32((b), 7);              \
	} while (0)


static inline uint32_t load32le(const uint8_t* data) {
	return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

static inline void store32le(uint8_t* data, uint32_t value) {
	data[0] = (uint8_t)value;
	data[1] = (uint8_t)(value >> 8);
	data[2] = (uint8_t)(value >> 16);
	data[3] = (uint8_t)(value >> 24);
}

static inline void store64le(uint8_t* data, uint64_t value) {
	store32le(data + 0, (uint32_t)value);
	store32le(data + 4, (uint32_t)(value >> 32));
}


/*
 * ChaCha20
 */

static void chacha20_rounds(uint32_t x[16]) {
	for (unsigned int round = 0; round < CHACHA20_ROUNDS; round++) {
		CHACHA20_QUARTER_ROUND(x[0], x[4], x[8], x[12]);
		CHACHA20_QUARTER_ROUND(x[1], x[5], x[9], x[13]);
		CHACHA20_QUARTER_ROUND(x[2], x[6], x[10], x[14]);
		CHACHA20_QUARTER_ROUND(x[3], x[7], x[11], x[15]);
		CHACHA20_QUARTER_ROUND(x[0], x[5], x[10], x[15]);
		CHACHA20_QUARTER_ROUND(x[1], x[6], x[11], x[12]);
		CHACHA20_QUARTER_ROUND(x[2], x[7], x[8], x[13]);
		CHACHA20_QUARTER_ROUND(x[3], x[4], x[9], x[14]);
	}
}

static void chacha20_init_key_state(uint32_t state[16], const uint8_t key[CHACHA20POLY1305_KEY_SIZE]) {
	static const uint32_t constants[4] = {0x61707865U, 0x3320646EU, 0x79622D32U, 0x6B206574U};

	for (size_t i = 0; i < 4; i++)
		state[i] = constants[i];

	for (size_t i = 0; i < 8; i++)
		state[4 + i] = load32le(key + 4 * i);

	/* The IETF block counter, overwritten per block before every use */
	state[12] = 0;
}

/* Writes the full 64-byte keystream block for the given 32-bit block counter. */
static void chacha20_block(uint8_t out[CHACHA20_BLOCK_SIZE], const uint32_t state[16], uint32_t counter) {
	uint32_t input[16];
	uint32_t x[16];

	for (size_t i = 0; i < 16; i++)
		input[i] = state[i];

	input[12] = counter;

	for (size_t i = 0; i < 16; i++)
		x[i] = input[i];

	chacha20_rounds(x);

	for (size_t i = 0; i < 16; i++)
		store32le(out + 4 * i, x[i] + input[i]);
}

/* XORs size bytes with the ChaCha20 keystream starting at the given counter.
 * out and in may be the same buffer. */
static void chacha20_xor(uint8_t* out, const uint8_t* in, size_t size, const uint32_t state[16], uint32_t counter) {
	uint8_t keystream[CHACHA20_BLOCK_SIZE];

	while (size > 0) {
		size_t take = (size < CHACHA20_BLOCK_SIZE) ? size : CHACHA20_BLOCK_SIZE;

		chacha20_block(keystream, state, counter);

		for (size_t i = 0; i < take; i++)
			out[i] = (uint8_t)(in[i] ^ keystream[i]);

		in += take;
		out += take;
		size -= take;
		counter++;
	}
}


/*
 * HChaCha20
 */

static void hchacha20(uint8_t subkey[CHACHA20POLY1305_KEY_SIZE], const uint8_t key[CHACHA20POLY1305_KEY_SIZE], const uint8_t salt[16]) {
	uint32_t x[16];

	chacha20_init_key_state(x, key);

	for (size_t i = 0; i < 4; i++)
		x[12 + i] = load32le(salt + 4 * i);

	chacha20_rounds(x);

	for (size_t i = 0; i < 4; i++) {
		store32le(subkey + 4 * i, x[i]);
		store32le(subkey + 16 + 4 * i, x[12 + i]);
	}
}


/*
 * Poly1305
 */

typedef struct {
	uint32_t r[5];
	uint32_t h[5];
	uint32_t pad[4];
} poly1305_state_t;

static void poly1305_init(poly1305_state_t* state, const uint8_t key[POLY1305_KEY_SIZE]) {
	/* r, clamped: the top four bits of every 32-bit word and the low two
	 * bits of the last word are cleared */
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

/* Processes size bytes (a multiple of 16) as full Poly1305 blocks.  Every
 * block here carries the 2^128 bit: the AEAD input is zero-padded to whole
 * blocks, so no partial final block ever reaches this function. */
static void poly1305_blocks(poly1305_state_t* state, const uint8_t* data, size_t size) {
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
	const uint32_t hibit = 1U << 24; /* the 1 bit above bit 127 */

	while (size >= POLY1305_BLOCK_SIZE) {
		uint64_t d0;
		uint64_t d1;
		uint64_t d2;
		uint64_t d3;
		uint64_t d4;
		uint32_t carry;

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

		carry = (uint32_t)(d0 >> 26);
		h0 = (uint32_t)d0 & 0x3FFFFFFU;
		d1 += carry;

		carry = (uint32_t)(d1 >> 26);
		h1 = (uint32_t)d1 & 0x3FFFFFFU;
		d2 += carry;

		carry = (uint32_t)(d2 >> 26);
		h2 = (uint32_t)d2 & 0x3FFFFFFU;
		d3 += carry;

		carry = (uint32_t)(d3 >> 26);
		h3 = (uint32_t)d3 & 0x3FFFFFFU;
		d4 += carry;

		carry = (uint32_t)(d4 >> 26);
		h4 = (uint32_t)d4 & 0x3FFFFFFU;
		h0 += carry * 5;

		carry = h0 >> 26;
		h0 &= 0x3FFFFFFU;
		h1 += carry;

		data += POLY1305_BLOCK_SIZE;
		size -= POLY1305_BLOCK_SIZE;
	}

	state->h[0] = h0;
	state->h[1] = h1;
	state->h[2] = h2;
	state->h[3] = h3;
	state->h[4] = h4;
}

/* Absorbs arbitrary data as AEAD does: whole 16-byte blocks, then the tail
 * zero-padded to a full block (the zero bytes are part of the MAC input). */
static void poly1305_update_padded(poly1305_state_t* state, const uint8_t* data, size_t size) {
	size_t full_size = size - (size % POLY1305_BLOCK_SIZE);

	if (full_size > 0)
		poly1305_blocks(state, data, full_size);

	if (size % POLY1305_BLOCK_SIZE != 0) {
		uint8_t block[POLY1305_BLOCK_SIZE];

		memset(block, 0, sizeof(block));                   // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		memcpy(block, data + full_size, size - full_size); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		poly1305_blocks(state, block, sizeof(block));
	}
}

static void poly1305_finish(poly1305_state_t* state, uint8_t tag[CHACHA20POLY1305_TAG_SIZE]) {
	uint32_t h0 = state->h[0];
	uint32_t h1 = state->h[1];
	uint32_t h2 = state->h[2];
	uint32_t h3 = state->h[3];
	uint32_t h4 = state->h[4];
	uint32_t carry;

	/* Fully carry h */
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

	{
		/* Compute h + 5 - 2^130 and select it when h >= 2^130 - 5 */
		uint32_t g0 = h0 + 5;
		uint32_t g1;
		uint32_t g2;
		uint32_t g3;
		uint32_t g4;
		uint32_t select;

		carry = g0 >> 26;
		g0 &= 0x3FFFFFFU;
		g1 = h1 + carry;
		carry = g1 >> 26;
		g1 &= 0x3FFFFFFU;
		g2 = h2 + carry;
		carry = g2 >> 26;
		g2 &= 0x3FFFFFFU;
		g3 = h3 + carry;
		carry = g3 >> 26;
		g3 &= 0x3FFFFFFU;
		g4 = h4 + carry;

		select = (uint32_t)0 - ((g4 >> 26) & 1U);
		g4 &= 0x3FFFFFFU;

		h0 = (h0 & ~select) | (g0 & select);
		h1 = (h1 & ~select) | (g1 & select);
		h2 = (h2 & ~select) | (g2 & select);
		h3 = (h3 & ~select) | (g3 & select);
		h4 = (h4 & ~select) | (g4 & select);
	}

	/* h = h mod 2^128, packed as four 32-bit little-endian words */
	h0 = h0 | ((h1 & 0x3FU) << 26);
	h1 = (h1 >> 6) | ((h2 & 0xFFFU) << 20);
	h2 = (h2 >> 12) | ((h3 & 0x3FFFFU) << 14);
	h3 = (h3 >> 18) | ((h4 & 0xFFFFFFU) << 8);

	{
		/* tag = (h + pad) mod 2^128 */
		uint64_t f0 = (uint64_t)h0 + state->pad[0];
		uint64_t f1 = (uint64_t)h1 + state->pad[1] + (f0 >> 32);
		uint64_t f2 = (uint64_t)h2 + state->pad[2] + (f1 >> 32);
		uint64_t f3 = (uint64_t)h3 + state->pad[3] + (f2 >> 32);

		store32le(tag + 0, (uint32_t)f0);
		store32le(tag + 4, (uint32_t)f1);
		store32le(tag + 8, (uint32_t)f2);
		store32le(tag + 12, (uint32_t)f3);
	}
}


/*
 * AEAD
 */

static void chacha20poly1305_setup(
	uint32_t state[16],
	uint8_t one_time_key[POLY1305_KEY_SIZE],
	const uint8_t key[CHACHA20POLY1305_KEY_SIZE],
	const uint8_t nonce[CHACHA20POLY1305_NONCE_SIZE]
) {
	uint8_t subkey[CHACHA20POLY1305_KEY_SIZE];
	uint8_t block[CHACHA20_BLOCK_SIZE];

	hchacha20(subkey, key, nonce);
	chacha20_init_key_state(state, subkey);
	/* IETF nonce = 00 00 00 00 || nonce[16..23] */
	state[13] = 0;
	state[14] = load32le(nonce + 16);
	state[15] = load32le(nonce + 20);

	chacha20_block(block, state, 0);
	memcpy(one_time_key, block, POLY1305_KEY_SIZE); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

	memset(subkey, 0, sizeof(subkey)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memset(block, 0, sizeof(block));   // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
}

static void chacha20poly1305_mac(
	uint8_t tag[CHACHA20POLY1305_TAG_SIZE],
	const uint8_t one_time_key[POLY1305_KEY_SIZE],
	const void* aad,
	size_t aad_size,
	const void* cipher,
	size_t cipher_size
) {
	poly1305_state_t state;
	uint8_t lengths[16];

	poly1305_init(&state, one_time_key);
	poly1305_update_padded(&state, (const uint8_t*)aad, aad_size);
	poly1305_update_padded(&state, (const uint8_t*)cipher, cipher_size);

	/* RFC 8439: 64-bit little-endian AAD length, then ciphertext length */
	store64le(lengths + 0, (uint64_t)aad_size);
	store64le(lengths + 8, (uint64_t)cipher_size);
	poly1305_blocks(&state, lengths, sizeof(lengths));

	poly1305_finish(&state, tag);

	memset(&state, 0, sizeof(state)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
}

static bool chacha20poly1305_tag_equal(
	const uint8_t left[CHACHA20POLY1305_TAG_SIZE],
	const uint8_t right[CHACHA20POLY1305_TAG_SIZE]
) {
	uint32_t difference = 0;

	/* Constant time: no early exit, and the result is the OR of every
	 * differing bit rather than the verdict of a memcmp. */
	for (size_t i = 0; i < CHACHA20POLY1305_TAG_SIZE; i++)
		difference |= (uint32_t)(left[i] ^ right[i]);

	return difference == 0;
}

static bool chacha20poly1305_validate(
	const uint8_t* key,
	const uint8_t* nonce,
	const uint8_t* tag,
	const void* aad,
	size_t aad_size,
	const void* input,
	size_t input_size,
	const void* output
) {
	if (key == NULL || nonce == NULL || tag == NULL)
		return false;

	if (aad_size > 0 && aad == NULL)
		return false;

	if (input_size > 0 && (input == NULL || output == NULL))
		return false;

#if SIZE_MAX > UINT64_MAX
	/* The lengths are encoded as 64-bit words inside the MAC input */
	if (aad_size > (size_t)UINT64_MAX || input_size > (size_t)UINT64_MAX)
		return false;
#endif

	/* Nothing larger than PTRDIFF_MAX can be a valid object; the second
	 * bound is the ChaCha20 block counter ceiling from RFC 8439. On a 32-bit
	 * size_t the counter ceiling is unreachable by construction. */
	if (aad_size > (size_t)PTRDIFF_MAX || input_size > (size_t)PTRDIFF_MAX)
		return false;

#if SIZE_MAX > UINT32_MAX
	if ((uint64_t)input_size > CHACHA20_MAX_MESSAGE_SIZE)
		return false;
#endif

	return true;
}

bool chacha20poly1305_encrypt(
	const uint8_t key[CHACHA20POLY1305_KEY_SIZE],
	const uint8_t nonce[CHACHA20POLY1305_NONCE_SIZE],
	const void* aad,
	size_t aad_size,
	const void* plain,
	size_t plain_size,
	void* cipher,
	uint8_t tag[CHACHA20POLY1305_TAG_SIZE]
) {
	uint32_t state[16];
	uint8_t one_time_key[POLY1305_KEY_SIZE];

	if (!chacha20poly1305_validate(key, nonce, tag, aad, aad_size, plain, plain_size, cipher))
		return false;

	chacha20poly1305_setup(state, one_time_key, key, nonce);

	chacha20_xor(cipher, plain, plain_size, state, 1);
	chacha20poly1305_mac(tag, one_time_key, aad, aad_size, cipher, plain_size);

	memset(one_time_key, 0, sizeof(one_time_key)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memset(state, 0, sizeof(state));               // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	return true;
}

bool chacha20poly1305_decrypt(
	const uint8_t key[CHACHA20POLY1305_KEY_SIZE],
	const uint8_t nonce[CHACHA20POLY1305_NONCE_SIZE],
	const void* aad,
	size_t aad_size,
	const void* cipher,
	size_t cipher_size,
	const uint8_t tag[CHACHA20POLY1305_TAG_SIZE],
	void* plain
) {
	uint32_t state[16];
	uint8_t one_time_key[POLY1305_KEY_SIZE];
	uint8_t expected_tag[CHACHA20POLY1305_TAG_SIZE];
	bool valid;

	if (!chacha20poly1305_validate(key, nonce, tag, aad, aad_size, cipher, cipher_size, plain))
		return false;

	chacha20poly1305_setup(state, one_time_key, key, nonce);

	/* The tag covers the AAD and the ciphertext, so verify it before the
	 * output buffer is touched: a forged message leaves plain intact. */
	chacha20poly1305_mac(expected_tag, one_time_key, aad, aad_size, cipher, cipher_size);
	valid = chacha20poly1305_tag_equal(expected_tag, tag);

	if (valid)
		chacha20_xor(plain, cipher, cipher_size, state, 1);

	memset(one_time_key, 0, sizeof(one_time_key)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memset(expected_tag, 0, sizeof(expected_tag)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memset(state, 0, sizeof(state));               // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

	return valid;
}
