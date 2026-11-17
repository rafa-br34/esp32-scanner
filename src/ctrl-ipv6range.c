#include "ctrl-ipv6range.h"

#include <stdlib.h>
#include <string.h>

#define IPV6_RUN_BYTES 24u /* 16 B base + 8 B cum */

/*
 * No __int128 anywhere: 32-bit targets generally do not have it (clang refuses
 * it on i386, GCC only provides it where the target has a 128-bit integer
 * mode), and the hot path does not need it - a 16-byte address is handled as
 * four u32 words, and the only wide operations are u64 add/compare, which the
 * compiler turns into two 32-bit instructions each and never into a libcall.
 */

static inline __attribute__((always_inline)) int addr_cmp(
	const uint32_t a[4],
	const uint32_t b[4]
) {
	for (int i = 0; i < 4; i++)
		if (a[i] != b[i])
			return (a[i] < b[i]) ? -1 : 1;

	return 0;
}

/* w += 1 */
static inline void addr_next(uint32_t w[4]) {
	for (int i = 3; i >= 0; i--)
		if (++w[i])
			break;
}

static inline void addr_copy(uint32_t dst[4], const uint32_t src[4]) {
	for (int i = 0; i < 4; i++)
		dst[i] = src[i];
}

/* w += off, where off < 2^64 and w is a big-endian 4-word address.
 *
 * Written out in 32-bit words on purpose: on a 32-bit target the compiler's
 * uint64_t version of this compiles to 12 instructions while the word form is
 * 8 (measured, see poc/dsh/src/width-asm.c), and there is no wider type to
 * lean on anyway (__int128 does not exist on 32-bit targets such as Xtensa). */
static inline void addr_add_u64(uint32_t w[4], uint64_t off) {
	uint32_t lo = (uint32_t)off;
	uint32_t hi = (uint32_t)(off >> 32);
	uint32_t c;
	uint64_t s;

	s = (uint64_t)w[3] + lo;
	w[3] = (uint32_t)s;
	c = (uint32_t)(s >> 32);

	s = (uint64_t)w[2] + hi + c;
	w[2] = (uint32_t)s;
	c = (uint32_t)(s >> 32);

	s = (uint64_t)w[1] + c;
	w[1] = (uint32_t)s;
	c = (uint32_t)(s >> 32);

	w[0] += c;
}

/* (last - first), valid when first <= last.  Fails when the distance does not
 * fit in 64 bits, i.e. the run holds more than 2^64 addresses. */
static inline bool addr_diff_m1(const uint32_t first[4], const uint32_t last[4], uint64_t* out) {
	uint64_t lo = (((uint64_t)last[2] << 32) | last[3]) - (((uint64_t)first[2] << 32) | first[3]);
	uint64_t hi = (((uint64_t)last[0] << 32) | last[1]) - (((uint64_t)first[0] << 32) | first[1]);

	if (lo > (((uint64_t)last[2] << 32) | last[3])) /* borrow */
		hi--;

	if (hi != 0)
		return false;

	*out = lo;
	return true;
}

static void addr_to_out(const uint32_t w[4], ipv6_addr_t* out) {
	for (int i = 0; i < 4; i++) {
		out->bytes[4 * i + 0] = (uint8_t)(w[i] >> 24);
		out->bytes[4 * i + 1] = (uint8_t)(w[i] >> 16);
		out->bytes[4 * i + 2] = (uint8_t)(w[i] >> 8);
		out->bytes[4 * i + 3] = (uint8_t)w[i];
	}
}

/* Number of entries a[0..count-1] with a[i] <= key, non-decreasing array.
 * Branchless binary lifting over u64 (two 32-bit compares per probe). */
static inline __attribute__((always_inline)) uint32_t count_le_u64(
	const uint64_t* a,
	uint32_t count,
	uint64_t key
) {
	uint32_t k = 0;
	uint32_t step = count ? (1u << (31 - (uint32_t)__builtin_clz(count))) : 0u;

	while (step) {
		uint32_t j = k + step;
		uint32_t jj = (j <= count) ? j : count;

		k = ((j <= count) && (a[jj - 1] <= key)) ? j : k;
		step >>= 1;
	}

	return k;
}

static int spec_compare(const void* a, const void* b) {
	return addr_cmp(((const ipv6range_spec_t*)a)->first, ((const ipv6range_spec_t*)b)->first);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
bool ipv6range_init(ipv6range_t* pr, const ipv6range_spec_t* specs, size_t spec_count) {
	*pr = (ipv6range_t){0};

	if (!specs || spec_count == 0)
		return true;

	ipv6range_spec_t* merged =
		(ipv6range_spec_t*)malloc(spec_count * sizeof(ipv6range_spec_t));
	if (!merged)
		return false;

	for (size_t i = 0; i < spec_count; i++) {
		addr_copy(merged[i].first, specs[i].first);
		addr_copy(merged[i].last, specs[i].last);

		if (addr_cmp(merged[i].first, merged[i].last) > 0) { /* tolerate inversion */
			uint32_t t[4];

			addr_copy(t, merged[i].first);
			addr_copy(merged[i].first, merged[i].last);
			addr_copy(merged[i].last, t);
		}
	}

	qsort(merged, spec_count, sizeof(ipv6range_spec_t), spec_compare);

	/* merge overlapping and adjacent ranges in place */
	uint32_t count = 0;
	for (size_t i = 0; i < spec_count; i++) {
		if (!count) {
			merged[count++] = merged[i];
			continue;
		}

		if (addr_cmp(merged[i].first, merged[count - 1].last) <= 0) {
			if (addr_cmp(merged[i].last, merged[count - 1].last) > 0)
				addr_copy(merged[count - 1].last, merged[i].last);
			continue;
		}

		uint32_t next[4];
		addr_copy(next, merged[count - 1].last);
		addr_next(next);

		if (addr_cmp(next, merged[i].first) == 0) {
			addr_copy(merged[count - 1].last, merged[i].last);
			continue;
		}

		merged[count++] = merged[i];
	}

	if (count == 0) {
		free(merged);
		return true;
	}

	/* ---- total address count, and reject what cannot be enumerated ------ */
	uint64_t sum_m1 = 0;

	for (uint32_t i = 0; i < count; i++) {
		uint64_t len_m1;

		if (!addr_diff_m1(merged[i].first, merged[i].last, &len_m1) ||
			sum_m1 > UINT64_MAX - len_m1) {
			free(merged);
			return false; /* more than 2^64 addresses: a sampling domain */
		}

		sum_m1 += len_m1;
	}

	if (sum_m1 > UINT64_MAX - (uint64_t)count + 1u) {
		free(merged);
		return false;
	}

	pr->count_m1 = sum_m1 + (uint64_t)count - 1u;

	/* ---- pick the representation --------------------------------------- */
	enum { PLAN_SINGLE = 0,
		   PLAN_RUNS } chosen;

	if (count == 1)
		chosen = PLAN_SINGLE;
	else if (count <= IPV6RANGE_MAX_RUNS)
		chosen = PLAN_RUNS;
	else {
		free(merged);
		return false; /* more ranges than the cap allows */
	}

	if (chosen == PLAN_SINGLE) {
		pr->mode = IPV6RANGE_SINGLE;
		addr_copy(pr->single_first, merged[0].first);
		pr->run_count = 1;
		free(merged);
		return true;
	}

	pr->mode = IPV6RANGE_RUNS;
	pr->run_count = (uint16_t)count;
	pr->base = (uint32_t*)malloc((size_t)count * 4u * sizeof(uint32_t));
	pr->cum = (uint64_t*)malloc((size_t)count * sizeof(uint64_t));

	if (!pr->base || !pr->cum) {
		free(merged);
		ipv6range_free(pr);
		return false;
	}

	uint64_t cum = 0;
	for (uint32_t i = 0; i < count; i++) {
		uint64_t len_m1;

		addr_copy(&pr->base[4u * i], merged[i].first);
		pr->cum[i] = cum;

		(void)addr_diff_m1(merged[i].first, merged[i].last, &len_m1);
		cum += len_m1 + 1u;
	}

	free(merged);
	return true;
}

void ipv6range_select(const ipv6range_t* pr, uint64_t index, ipv6_addr_t* out) {
	uint32_t w[4];

	if (pr->mode == IPV6RANGE_SINGLE) {
		addr_copy(w, pr->single_first);
		addr_add_u64(w, index);
		addr_to_out(w, out);
		return;
	}

	if (pr->mode == IPV6RANGE_RUNS) {
		uint32_t k = count_le_u64(pr->cum, pr->run_count, index);

		addr_copy(w, &pr->base[4u * (k - 1u)]);
		addr_add_u64(w, index - pr->cum[k - 1u]);
		addr_to_out(w, out);
		return;
	}

	*out = (ipv6_addr_t){0};
}

uint64_t ipv6range_count_m1(const ipv6range_t* pr) {
	return (pr->mode == IPV6RANGE_EMPTY) ? 0u : pr->count_m1;
}

size_t ipv6range_bytes(const ipv6range_t* pr) {
	size_t bytes = sizeof(*pr);

	if (pr->mode == IPV6RANGE_RUNS)
		bytes += (size_t)pr->run_count * IPV6_RUN_BYTES;

	return bytes;
}

void ipv6range_free(ipv6range_t* pr) {
	free(pr->base);
	free(pr->cum);
	*pr = (ipv6range_t){0};
}

/* ------------------------------------------------------------ text parsing */

static bool parse_hex(const char** pp, uint32_t* out) {
	const char* p = *pp;
	uint32_t v = 0;
	uint32_t digits = 0;

	for (;;) {
		int c = (unsigned char)*p;
		uint32_t d;

		if (c >= '0' && c <= '9')
			d = (uint32_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			d = (uint32_t)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			d = (uint32_t)(c - 'A' + 10);
		else
			break;

		if (++digits > 4)
			return false;

		v = (v << 4) | d;
		p++;
	}

	if (!digits)
		return false;

	*pp = p;
	*out = v;
	return true;
}

static bool is_hex(int c) {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* groups after a "::" (or the whole address for a leading "::"), comma-free */
static bool parse_tail(const char** pp, uint16_t* out, uint32_t* n) {
	const char* p = *pp;

	for (;;) {
		uint32_t v;

		if (!is_hex((unsigned char)*p))
			break;

		if (*n >= 8 || !parse_hex(&p, &v))
			return false;

		out[(*n)++] = (uint16_t)v;

		if (*p != ':')
			break; /* '\0', '/' or '-' ends the address */

		p++;

		if (*p == '\0')
			return false; /* trailing ':' */
	}

	*pp = p;
	return true;
}

/*
 * Parses a textual address into four big-endian words.  "::" splits the input
 * into the groups before it (head) and the groups after it (tail), which is
 * what makes "::1", "2001:db8::/32" and "::/0" all fall out of one code path.
 */
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static bool parse_ipv6(const char** pp, uint32_t w[4]) {
	const char* p = *pp;
	uint16_t head[8];
	uint16_t tail[8];
	uint32_t nh = 0;
	uint32_t nt = 0;
	bool gap = false;

	if (p[0] == ':') {
		if (p[1] != ':')
			return false;

		gap = true;
		p += 2;

		if (!parse_tail(&p, tail, &nt))
			return false;
	}
	else {
		for (;;) {
			uint32_t v;

			if (!is_hex((unsigned char)*p))
				break;

			if (nh >= 8 || !parse_hex(&p, &v))
				return false;

			head[nh++] = (uint16_t)v;

			if (*p != ':')
				break; /* '\0', '/' or '-' ends the address */

			p++;

			if (*p == '\0')
				return false; /* trailing ':' */

			if (*p == ':') {
				gap = true;
				p++;

				if (!parse_tail(&p, tail, &nt))
					return false;

				break;
			}
		}
	}

	if (*p == ':')
		return false; /* stray or second "::" */

	if (!gap) {
		if (nh != 8)
			return false;
	}
	else if (nh + nt > 7) {
		return false; /* "::" must stand for at least one group */
	}

	uint16_t full[8] = {0};

	for (uint32_t i = 0; i < nh; i++)
		full[i] = head[i];

	for (uint32_t i = 0; i < nt; i++)
		full[8u - nt + i] = tail[i];

	for (int i = 0; i < 4; i++)
		w[i] = ((uint32_t)full[2 * i] << 16) | full[2 * i + 1];

	*pp = p;
	return true;
}

static void cidr_range(const uint32_t addr[4], uint32_t len, uint32_t first[4], uint32_t last[4]) {
	for (int i = 0; i < 4; i++) {
		uint32_t bits = 0;
		uint32_t mask;

		if (len > 32u * (uint32_t)i)
			bits = len - 32u * (uint32_t)i;

		if (bits > 32u)
			bits = 32u;

		mask = bits ? (uint32_t)(0xFFFFFFFFu << (32u - bits)) : 0u;
		first[i] = addr[i] & mask;
		last[i] = first[i] | ~mask;
	}
}

bool ipv6range_spec_parse(const char* text, ipv6range_spec_t* out) {
	const char* p = text;
	uint32_t addr[4];

	if (!text || !parse_ipv6(&p, addr))
		return false;

	if (*p == '/') {
		uint32_t len = 0;
		uint32_t digits = 0;

		p++;

		while (*p >= '0' && *p <= '9') {
			if (++digits > 3)
				return false;

			len = len * 10u + (uint32_t)(*p - '0');
			p++;
		}

		if (!digits || len > 128u || *p != '\0')
			return false;

		cidr_range(addr, len, out->first, out->last);
		return true;
	}

	if (*p == '-') {
		uint32_t last[4];

		p++;

		if (!parse_ipv6(&p, last) || *p != '\0')
			return false;

		if (addr_cmp(last, addr) < 0)
			return false;

		addr_copy(out->first, addr);
		addr_copy(out->last, last);
		return true;
	}

	if (*p != '\0')
		return false;

	addr_copy(out->first, addr);
	addr_copy(out->last, addr);
	return true;
}
