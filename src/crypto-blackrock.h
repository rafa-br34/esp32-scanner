#ifndef _INC_ESP32_SCANNER_BLACKROCK
#define _INC_ESP32_SCANNER_BLACKROCK

#include <stddef.h>
#include <stdint.h>
#include <assert.h>

/*
 * BlackRock: a keyed bijection over [0, limit), i.e. a storable-free way to
 * walk a scan space in pseudorandom order (Masscan's scheme).  Two sizes share
 * the same round function:
 *
 *   blackrock32 - limits up to 2^32-1.  Unbalanced split a*b >= limit, so
 *                 cycle walking almost never rejects.
 *   blackrock64 - limits up to (2^32-1)^2 ~ 1.8e19.  Same construction with the
 *                 split chosen as a = ceil(sqrt(limit)), b = ceil(limit/a),
 *                 both 32-bit, so every round is 32-bit arithmetic and no
 *                 64-bit multiply or divide lands in the inner loop.  The only
 *                 wide operations are one 64-by-32 division at entry, one
 *                 32x32->64 multiply at exit, and the u64 compare that rejects
 *                 out-of-range values (a < 1 in 2^32 event, because a*b is
 *                 within about sqrt(limit) of limit).
 *
 * A 64-bit index does not fit in a uint32_t, so the two sizes cannot share an
 * API; both are called blackrock because the module (and the round function)
 * is shared.
 */

struct blackrock32 {
	uint32_t limit;
	uint32_t a, b;
	uint32_t seed;
	size_t rounds;
};

struct blackrock64 {
	uint64_t limit;
	uint32_t a, b;
	uint32_t seed;
	size_t rounds;
};

void blackrock32_init(struct blackrock32* br, uint32_t limit, uint32_t seed, size_t rounds);
uint32_t blackrock32_shuffle(const struct blackrock32* br, uint32_t m);
uint32_t blackrock32_unshuffle(const struct blackrock32* br, uint32_t m);

void blackrock64_init(struct blackrock64* br, uint64_t limit, uint32_t seed, size_t rounds);
uint64_t blackrock64_shuffle(const struct blackrock64* br, uint64_t m);
uint64_t blackrock64_unshuffle(const struct blackrock64* br, uint64_t m);

#endif
