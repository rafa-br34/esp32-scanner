/*
 * 32-bit re-implementation of the BlackRock algorithm found in Masscan
 * https://github.com/robertdavidgraham/masscan/blob/master/src/crypto-blackrock.c
 */

#include <stdint.h>
#include <math.h>

#include "crypto-blackrock.h"

static const uint8_t BLACKROCK_SBOX[256] = {
	// clang-format off
	0x91, 0x58, 0xB3, 0x31, 0x6C, 0x33, 0xDA, 0x88,
	0x57, 0xDD, 0x8C, 0xF2, 0x29, 0x5A, 0x08, 0x9F,
	0x49, 0x34, 0xCE, 0x99, 0x9E, 0xBF, 0x0F, 0x81,
	0xD4, 0x2F, 0x92, 0x3F, 0x95, 0xF5, 0x23, 0x00,
	0x0D, 0x3E, 0xA8, 0x90, 0x98, 0xDD, 0x20, 0x00,
	0x03, 0x69, 0x0A, 0xCA, 0xBA, 0x12, 0x08, 0x41,
	0x6E, 0xB9, 0x86, 0xE4, 0x50, 0xF0, 0x84, 0xE2,
	0xB3, 0xB3, 0xC8, 0xB5, 0xB2, 0x2D, 0x18, 0x70,

	0x0A, 0xD7, 0x92, 0x90, 0x9E, 0x1E, 0x0C, 0x1F,
	0x08, 0xE8, 0x06, 0xFD, 0x85, 0x2F, 0xAA, 0x5D,
	0xCF, 0xF9, 0xE3, 0x55, 0xB9, 0xFE, 0xA6, 0x7F,
	0x44, 0x3B, 0x4A, 0x4F, 0xC9, 0x2F, 0xD2, 0xD3,
	0x8E, 0xDC, 0xAE, 0xBA, 0x4F, 0x02, 0xB4, 0x76,
	0xBA, 0x64, 0x2D, 0x07, 0x9E, 0x08, 0xEC, 0xBD,
	0x52, 0x29, 0x07, 0xBB, 0x9F, 0xB5, 0x58, 0x6F,
	0x07, 0x55, 0xB0, 0x34, 0x74, 0x9F, 0x05, 0xB2,

	0xDF, 0xA9, 0xC6, 0x2A, 0xA3, 0x5D, 0xFF, 0x10,
	0x40, 0xB3, 0xB7, 0xB4, 0x63, 0x6E, 0xF4, 0x3E,
	0xEE, 0xF6, 0x49, 0x52, 0xE3, 0x11, 0xB3, 0xF1,
	0xFB, 0x60, 0x48, 0xA1, 0xA4, 0x19, 0x7A, 0x2E,
	0x90, 0x28, 0x90, 0x8D, 0x5E, 0x8C, 0x8C, 0xC4,
	0xF2, 0x4A, 0xF6, 0xB2, 0x19, 0x83, 0xEA, 0xED,
	0x6D, 0xBA, 0xFE, 0xD8, 0xB6, 0xA3, 0x5A, 0xB4,
	0x48, 0xFA, 0xBE, 0x5C, 0x69, 0xAC, 0x3C, 0x8F,

	0x63, 0xAF, 0xA4, 0x42, 0x25, 0x50, 0xAB, 0x65,
	0x80, 0x65, 0xB9, 0xFB, 0xC7, 0xF2, 0x2D, 0x5C,
	0xE3, 0x4C, 0xA4, 0xA6, 0x8E, 0x07, 0x9C, 0xEB,
	0x41, 0x93, 0x65, 0x44, 0x4A, 0x86, 0xC1, 0xF6,
	0x2C, 0x97, 0xFD, 0xF4, 0x6C, 0xDC, 0xE1, 0xE0,
	0x28, 0xD9, 0x89, 0x7B, 0x09, 0xE2, 0xA0, 0x38,
	0x74, 0x4A, 0xA6, 0x5E, 0xD2, 0xE2, 0x4D, 0xF3,
	0xF4, 0xC6, 0xBC, 0xA2, 0x51, 0x58, 0xE8, 0xAE
	// clang-format on
};


static inline uint32_t rotl32(uint32_t x, size_t n) {
	n &= 31;
	return (x << n) | (x >> ((32 - n) & 31));
}

static inline uint32_t round32(size_t round, uint32_t idx, uint32_t seed) {
	uint32_t x;

	idx ^= rotl32(seed, round);

	x = (uint32_t)BLACKROCK_SBOX[(idx) & 0xFF];
	x |= (uint32_t)BLACKROCK_SBOX[(idx >> 8) & 0xFF] << 8;
	x |= (uint32_t)BLACKROCK_SBOX[(idx >> 16) & 0xFF] << 16;
	x |= (uint32_t)BLACKROCK_SBOX[(idx >> 24) & 0xFF] << 24;

	// Finalize the avalanche (MurmurHash3 finalizer)
	x ^= x >> 16;
	x *= 0x7FEB352Du;
	x ^= x >> 15;
	x *= 0x846CA68Bu;
	x ^= x >> 16;

	return x;
}

static inline uint32_t encrypt32(
	size_t rounds,
	uint32_t a,
	uint32_t b,
	uint32_t m,
	uint32_t seed
) {
	uint32_t l_half = m % a;
	uint32_t r_half = m / a;

	for (size_t j = 1; j <= rounds; j++) {
		uint32_t f = round32(j, r_half, seed);
		uint32_t tmp;

		// Reduce before adding (l_half + f would overflow uint32_t)
		if (j & 1)
			tmp = (l_half + f % a) % a;
		else
			tmp = (l_half + f % b) % b;

		l_half = r_half;
		r_half = tmp;
	}

	return (rounds & 1) ? (a * l_half + r_half) : (a * r_half + l_half);
}

static inline uint32_t decrypt32(
	size_t rounds,
	uint32_t a,
	uint32_t b,
	uint32_t m,
	uint32_t seed
) {
	uint32_t l_half;
	uint32_t r_half;
	uint32_t tmp;

	if (rounds & 1) {
		r_half = m % a;
		l_half = m / a;
	}
	else {
		l_half = m % a;
		r_half = m / a;
	}

	for (size_t j = rounds; j >= 1; j--) {
		uint32_t f = round32(j, l_half, seed);
		uint32_t mod = (j & 1) ? a : b;

		tmp = f % mod;
		tmp = (r_half >= tmp) ? (r_half - tmp) : (mod - ((tmp - r_half) % mod));
		if (tmp == mod)
			tmp = 0;

		r_half = l_half;
		l_half = tmp;
	}

	return a * r_half + l_half;
}

static inline uint32_t isqrt32(uint32_t n) {
	uint32_t root = 0;
	uint32_t bit = 1u << 30;

	while (bit > n) bit >>= 2;
	while (bit) {
		if (n >= root + bit) {
			n -= root + bit;
			root = (root >> 1) + bit;
		}
		else {
			root >>= 1;
		}
		bit >>= 2;
	}
	return root;
}


void blackrock32_init(struct blackrock32* br, uint32_t limit, uint32_t seed, size_t rounds) {
	assert(limit > 0 && "Limit must be above 0");

	uint32_t a;
	uint32_t b;

	if (limit == 0xFFFFFFFFu) {
		a = 65536;
		b = 65536;
	}
	else {
		uint32_t range = limit + 1;

		if (range < 9) {
			static const uint8_t small[9][2] = {
				{0, 0},
				{1, 1},
				{1, 2},
				{2, 2},
				{2, 3},
				{2, 3},
				{2, 3},
				{3, 3},
				{3, 3}
			};
			a = small[range][0];
			b = small[range][1];
		}
		else {
			a = isqrt32(range);
			b = range / a + (range % a != 0);
		}
	}

	br->limit = limit;
	br->a = a;
	br->b = b;
	br->seed = seed;
	br->rounds = rounds;
}

uint32_t blackrock32_shuffle(const struct blackrock32* br, uint32_t m) {
	uint32_t c = encrypt32(br->rounds, br->a, br->b, m, br->seed);

	while ((uint64_t)c >= br->limit)
		c = encrypt32(br->rounds, br->a, br->b, c, br->seed);

	return c;
}

uint32_t blackrock32_unshuffle(const struct blackrock32* br, uint32_t m) {
	uint32_t c = decrypt32(br->rounds, br->a, br->b, m, br->seed);

	while ((uint64_t)c >= br->limit)
		c = decrypt32(br->rounds, br->a, br->b, c, br->seed);

	return c;
}
/* -------------------------------------------------------------- 64-bit --- */

/*
 * A 64-bit limit cannot use the 32-bit split (a*b would overflow), so the
 * halves are chosen as close to sqrt(limit) as 32-bit integers allow: the
 * rounds then stay 32-bit, and the split/join is the only wide arithmetic.
 */

static inline uint64_t isqrt64(uint64_t n) {
	uint64_t root = 0;
	uint64_t bit = (uint64_t)1 << 62;

	while (bit > n)
		bit >>= 2;

	while (bit) {
		if (n >= root + bit) {
			n -= root + bit;
			root = (root >> 1) + bit;
		}
		else {
			root >>= 1;
		}

		bit >>= 2;
	}

	return root;
}

/* (l + f) mod, with l < 2^32 and f % mod < mod.  The 32-bit reference does
 * this in uint32_t, which is safe there only because a and b are at most
 * sqrt(2^32) = 65536; with 64-bit limits a and b can be up to 2^32-1, so the
 * sum needs 64 bits and the reduction is a genuine 64-bit modulo.  Skipping it
 * makes the permutation non-invertible for a != b. */
static inline uint32_t mod_add(uint32_t l, uint32_t f, uint32_t mod) {
	return (uint32_t)(((uint64_t)l + (f % mod)) % mod);
}

static inline uint64_t encrypt64(
	size_t rounds,
	uint32_t a,
	uint32_t b,
	uint64_t m,
	uint32_t seed
) {
	uint32_t l_half = (uint32_t)(m % a);
	uint32_t r_half = (uint32_t)(m / a);

	for (size_t j = 1; j <= rounds; j++) {
		uint32_t f = round32(j, r_half, seed);
		uint32_t tmp = mod_add(l_half, f, (j & 1) ? a : b);

		l_half = r_half;
		r_half = tmp;
	}

	return (rounds & 1) ? (uint64_t)a * l_half + r_half : (uint64_t)a * r_half + l_half;
}

static inline uint64_t decrypt64(
	size_t rounds,
	uint32_t a,
	uint32_t b,
	uint64_t m,
	uint32_t seed
) {
	uint32_t l_half;
	uint32_t r_half;
	uint32_t tmp;

	if (rounds & 1) {
		r_half = (uint32_t)(m % a);
		l_half = (uint32_t)(m / a);
	}
	else {
		l_half = (uint32_t)(m % a);
		r_half = (uint32_t)(m / a);
	}

	for (size_t j = rounds; j >= 1; j--) {
		uint32_t f = round32(j, l_half, seed);
		uint32_t mod = (j & 1) ? a : b;

		tmp = f % mod;
		tmp = (r_half >= tmp) ? (r_half - tmp) : (mod - ((tmp - r_half) % mod));
		if (tmp == mod)
			tmp = 0;

		r_half = l_half;
		l_half = tmp;
	}

	return (uint64_t)a * r_half + l_half;
}

void blackrock64_init(struct blackrock64* br, uint64_t limit, uint32_t seed, size_t rounds) {
	assert(limit > 0 && "Limit must be above 0");

	uint64_t a = isqrt64(limit);
	uint64_t b;

	if (a == 0)
		a = 1;

	b = limit / a + (limit % a != 0);

	/* a*b >= limit by construction and a*b < limit + a, so both halves fit in
	 * 32 bits for every limit up to (2^32-1)^2 ~ 1.8e19 */
	assert(a <= 0xFFFFFFFFu && b <= 0xFFFFFFFFu && "Limit too large for blackrock64");

	br->limit = limit;
	br->a = (uint32_t)a;
	br->b = (uint32_t)b;
	br->seed = seed;
	br->rounds = rounds;
}

uint64_t blackrock64_shuffle(const struct blackrock64* br, uint64_t m) {
	uint64_t c = encrypt64(br->rounds, br->a, br->b, m, br->seed);

	while (c >= br->limit)
		c = encrypt64(br->rounds, br->a, br->b, c, br->seed);

	return c;
}

uint64_t blackrock64_unshuffle(const struct blackrock64* br, uint64_t m) {
	uint64_t c = decrypt64(br->rounds, br->a, br->b, m, br->seed);

	while (c >= br->limit)
		c = decrypt64(br->rounds, br->a, br->b, c, br->seed);

	return c;
}
