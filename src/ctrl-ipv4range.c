#include "ctrl-ipv4range.h"

#include <stdlib.h>
#include <string.h>

#define IPV4_ADDR_MAX 0xFFFFFFFFu
#define IPV4_COST_RUN 8u /* cum[] + g[], one u32 each */

/*
 * Thresholds come from poc/dsh: a run table costs 8 B/run, a sorted array 4 B
 * per address, and the run table is only worth its O(log r) lookup when it is
 * at least twice as small as the array.  There is no bitmap mode on purpose -
 * 2^32 bits would be 512 MiB - so a configuration that is both large and
 * fragmented is rejected instead of silently allocating.
 */

enum plan {
	PLAN_EMPTY = 0,
	PLAN_SINGLE,
	PLAN_SINGLE_HOLE,
	PLAN_DENSE,
	PLAN_RUNS,
	PLAN_RUNS_LINEAR,
	PLAN_RUNS_HOLE
};

/* Number of entries a[0..count-1] with a[i] <= key, for a non-decreasing array.
 * Branchless binary lifting: no data-dependent branch per probe. */
static inline __attribute__((always_inline)) uint32_t count_le(
	const uint32_t* a,
	uint32_t count,
	uint32_t key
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
	const ipv4range_spec_t* x = (const ipv4range_spec_t*)a;
	const ipv4range_spec_t* y = (const ipv4range_spec_t*)b;

	return (x->first > y->first) - (x->first < y->first);
}

/* Maximal gaps between the merged runs, i.e. the addresses *not* in the set. */
static uint32_t count_holes(const ipv4range_spec_t* runs, uint32_t count) {
	uint32_t holes = 0;
	uint64_t cursor = 0;

	for (uint32_t i = 0; i < count; i++) {
		if ((uint64_t)runs[i].first > cursor)
			holes++;

		cursor = (uint64_t)runs[i].last + 1u;
	}

	if (cursor <= IPV4_ADDR_MAX)
		holes++;

	return holes;
}

static bool alloc_run_tables(ipv4range_t* pr, uint32_t count) {
	if (!count)
		return true; /* nothing to store; select is never called for it */

	pr->u.runs.key = (uint32_t*)malloc((size_t)count * sizeof(uint32_t));
	pr->u.runs.value = (uint32_t*)malloc((size_t)count * sizeof(uint32_t));

	return pr->u.runs.key != NULL && pr->u.runs.value != NULL;
}

/* forward run table: key[i] = cum[i], value[i] = g[i]; or the linear layout */
static void fill_forward(
	ipv4range_t* pr,
	const ipv4range_spec_t* runs,
	uint32_t count,
	bool linear
) {
	uint64_t cum = 0;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t len = runs[i].last - runs[i].first + 1u;

		if (linear) {
			pr->u.runs.key[i] = runs[i].first;
			pr->u.runs.value[i] = len;
		}
		else {
			pr->u.runs.key[i] = (uint32_t)cum;
			pr->u.runs.value[i] = (uint32_t)((uint64_t)runs[i].first - cum);
		}

		cum += len;
	}
}

/* dual run table over the holes: key[i] = g[i] (searched), value[i] = cum[i].
 * Written in a single pass, so the returned count is exactly the number of
 * entries initialized.  A set of k runs has at most k + 1 gaps. */
static uint32_t fill_holes(
	ipv4range_t* pr,
	const ipv4range_spec_t* runs,
	uint32_t count,
	uint32_t cap
) {
	uint64_t cum = 0;    /* holes counted so far */
	uint64_t cursor = 0; /* first address not yet classified */
	uint32_t k = 0;

	for (uint32_t i = 0; i < count && k < cap; i++) {
		if ((uint64_t)runs[i].first > cursor) {
			pr->u.runs.key[k] = (uint32_t)(cursor - cum);
			pr->u.runs.value[k] = (uint32_t)cum;
			cum += (uint64_t)runs[i].first - cursor;
			k++;
		}

		cursor = (uint64_t)runs[i].last + 1u;
	}

	if (cursor <= IPV4_ADDR_MAX && k < cap) {
		pr->u.runs.key[k] = (uint32_t)(cursor - cum);
		pr->u.runs.value[k] = (uint32_t)cum;
		cum += (uint64_t)IPV4_ADDR_MAX + 1u - cursor;
		k++;
	}

	pr->hole_count = (uint32_t)cum;
	return k;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
bool ipv4range_init(ipv4range_t* pr, const ipv4range_spec_t* specs, size_t spec_count) {
	*pr = (ipv4range_t){0};

	if (!specs || spec_count == 0)
		return true;

	ipv4range_spec_t* merged =
		(ipv4range_spec_t*)malloc(spec_count * sizeof(ipv4range_spec_t));
	if (!merged)
		return false;

	for (size_t i = 0; i < spec_count; i++) {
		uint32_t a = specs[i].first;
		uint32_t b = specs[i].last;

		if (a > b) { /* tolerate inverted input */
			uint32_t t = a;
			a = b;
			b = t;
		}

		merged[i].first = a;
		merged[i].last = b;
	}

	qsort(merged, spec_count, sizeof(ipv4range_spec_t), spec_compare);

	/* merge overlapping and adjacent ranges in place */
	uint32_t count = 0;
	for (size_t i = 0; i < spec_count; i++) {
		uint32_t prev_last;

		if (!count) {
			merged[count++] = merged[i];
			continue;
		}

		prev_last = merged[count - 1].last;

		if (merged[i].first <= prev_last || merged[i].first == prev_last + 1u) {
			if (merged[i].last > prev_last)
				merged[count - 1].last = merged[i].last;
			continue;
		}

		merged[count++] = merged[i];
	}

	if (count == 0) {
		free(merged);
		return true;
	}

	uint64_t addresses = 0;
	for (uint32_t i = 0; i < count; i++)
		addresses += (uint64_t)merged[i].last - merged[i].first + 1u;

	pr->count_m1 = (uint32_t)(addresses - 1u);

	/* ---- pick the representation ------------------------------------- */
	uint32_t holes = count_holes(merged, count);
	uint64_t cost_runs = (uint64_t)IPV4_COST_RUN * count;
	uint64_t cost_holes = (uint64_t)IPV4_COST_RUN * holes;
	uint64_t cost_dense = 4u * addresses;
	bool use_holes = cost_holes < cost_runs;
	uint64_t best_runs = use_holes ? cost_holes : cost_runs;

	enum plan chosen;
	if (count == 1)
		chosen = PLAN_SINGLE;
	else if (holes == 1)
		chosen = PLAN_SINGLE_HOLE;
	else if (best_runs * 2u <= cost_dense && best_runs <= IPV4RANGE_MAX_RUNS * (uint64_t)IPV4_COST_RUN)
		chosen = use_holes ? PLAN_RUNS_HOLE : PLAN_RUNS;
	else if (addresses <= IPV4RANGE_DENSE_MAX)
		chosen = PLAN_DENSE;
	else if (best_runs <= IPV4RANGE_MAX_RUNS * (uint64_t)IPV4_COST_RUN)
		chosen = use_holes ? PLAN_RUNS_HOLE : PLAN_RUNS;
	else
		chosen = PLAN_EMPTY; /* too fragmented: rejected below */

	/* a front-loaded set is cheaper to walk than to bisect */
	if (chosen == PLAN_RUNS) {
		uint64_t probe_cost = 0;

		for (uint32_t i = 0; i < count; i++)
			probe_cost += (uint64_t)i * ((uint64_t)merged[i].last - merged[i].first + 1u);

		if (probe_cost <= (uint64_t)IPV4RANGE_LINEAR_MAX_PROBE * addresses)
			chosen = PLAN_RUNS_LINEAR;
	}

	/* ---- build it ----------------------------------------------------- */
	bool ok = true;

	switch (chosen) {
		case PLAN_SINGLE:
			pr->mode = IPV4RANGE_SINGLE;
			pr->single_first = merged[0].first;
			pr->run_count = 1;
			break;

		case PLAN_SINGLE_HOLE: {
			/* one gap and at least two runs; adjacent runs are merged, so
			 * two runs give one gap and the gap is what lies between them */
			uint64_t first = (uint64_t)merged[0].last + 1u;
			uint64_t last = (uint64_t)merged[1].first - 1u;

			pr->mode = IPV4RANGE_SINGLE_HOLE;
			pr->single_first = (uint32_t)first;
			pr->hole_count = (uint32_t)(last - first + 1u);
			pr->run_count = (uint16_t)count;
			break;
		}

		case PLAN_DENSE:
			pr->mode = IPV4RANGE_DENSE;
			pr->run_count = (uint16_t)count;
			pr->u.ports = (uint32_t*)malloc((size_t)addresses * sizeof(uint32_t));

			if (!pr->u.ports) {
				ok = false;
				break;
			}

			{
				uint32_t k = 0;

				for (uint32_t i = 0; i < count; i++)
					for (uint32_t p = merged[i].first;; p++) {
						pr->u.ports[k++] = p;

						if (p == merged[i].last)
							break;
					}
			}
			break;

		case PLAN_RUNS:
		case PLAN_RUNS_LINEAR:
			pr->mode = (chosen == PLAN_RUNS) ? IPV4RANGE_RUNS : IPV4RANGE_RUNS_LINEAR;
			pr->run_count = (uint16_t)count;

			if (!alloc_run_tables(pr, count)) {
				ok = false;
				break;
			}

			fill_forward(pr, merged, count, chosen == PLAN_RUNS_LINEAR);
			break;

		case PLAN_RUNS_HOLE:
			pr->mode = IPV4RANGE_RUNS_HOLE;

			if (!alloc_run_tables(pr, holes)) {
				ok = false;
				break;
			}

			pr->run_count = (uint16_t)fill_holes(pr, merged, count, holes);
			break;

		default:
			pr->mode = IPV4RANGE_EMPTY;
			ok = false; /* more ranges than the cap allows */
			break;
	}

	free(merged);

	if (!ok)
		ipv4range_free(pr);

	return ok;
}

uint32_t ipv4range_select(const ipv4range_t* pr, uint32_t index) {
	switch (pr->mode) {
		case IPV4RANGE_SINGLE:
			return pr->single_first + index;

		case IPV4RANGE_SINGLE_HOLE:
			return (index < pr->single_first) ? index : index + pr->hole_count;

		case IPV4RANGE_DENSE:
			return pr->u.ports[index];

		case IPV4RANGE_RUNS_LINEAR: {
			uint32_t m = index;

			for (uint32_t i = 0;; i++) {
				uint32_t len = pr->u.runs.value[i];

				if (m < len)
					return pr->u.runs.key[i] + m;

				m -= len;
			}
		}

		case IPV4RANGE_RUNS: {
			uint32_t k = count_le(pr->u.runs.key, pr->run_count, index);

			return index + pr->u.runs.value[k - 1];
		}

		case IPV4RANGE_RUNS_HOLE: {
			uint32_t k = count_le(pr->u.runs.key, pr->run_count, index);

			return index + ((k < pr->run_count) ? pr->u.runs.value[k] : pr->hole_count);
		}

		default:
			return 0;
	}
}

void ipv4range_select_addr(const ipv4range_t* pr, uint32_t index, ipv4_addr_t* out) {
	/* the wire/struct form is network order; the iterator works host order */
	out->u32 = __builtin_bswap32(ipv4range_select(pr, index));
}

uint64_t ipv4range_count(const ipv4range_t* pr) {
	if (pr->mode == IPV4RANGE_EMPTY)
		return 0;

	return (uint64_t)pr->count_m1 + 1u;
}

size_t ipv4range_bytes(const ipv4range_t* pr) {
	size_t bytes = sizeof(*pr);

	switch (pr->mode) {
		case IPV4RANGE_DENSE:
			bytes += ((size_t)pr->count_m1 + 1u) * sizeof(uint32_t);
			break;
		case IPV4RANGE_RUNS:
		case IPV4RANGE_RUNS_LINEAR:
		case IPV4RANGE_RUNS_HOLE:
			bytes += (size_t)pr->run_count * 2u * sizeof(uint32_t);
			break;
		default:
			break;
	}

	return bytes;
}

void ipv4range_free(ipv4range_t* pr) {
	switch (pr->mode) {
		case IPV4RANGE_DENSE:
			free(pr->u.ports);
			break;
		case IPV4RANGE_RUNS:
		case IPV4RANGE_RUNS_LINEAR:
		case IPV4RANGE_RUNS_HOLE:
			free(pr->u.runs.key);
			free(pr->u.runs.value);
			break;
		default:
			break;
	}

	*pr = (ipv4range_t){0};
}

/* ------------------------------------------------------------ text parsing */

static bool parse_dec(const char** p, uint32_t max, uint32_t* out) {
	const char* s = *p;
	uint32_t v = 0;
	uint32_t digits = 0;

	while (*s >= '0' && *s <= '9') {
		if (++digits > 3)
			return false;

		v = v * 10u + (uint32_t)(*s - '0');

		if (v > max)
			return false;

		s++;
	}

	if (!digits)
		return false;

	*p = s;
	*out = v;
	return true;
}

static bool parse_addr(const char** p, uint32_t* out) {
	uint32_t o[4];

	for (int i = 0; i < 4; i++) {
		if (!parse_dec(p, 255u, &o[i]))
			return false;

		if (i < 3) {
			if (**p != '.')
				return false;

			(*p)++;
		}
	}

	*out = (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
	return true;
}

bool ipv4range_spec_parse(const char* text, ipv4range_spec_t* out) {
	const char* p = text;
	uint32_t addr;

	if (!text || !parse_addr(&p, &addr))
		return false;

	if (*p == '/') {
		uint32_t len;

		p++;

		if (!parse_dec(&p, 32u, &len))
			return false;

		if (*p != '\0')
			return false;

		uint32_t mask = len ? (uint32_t)(0xFFFFFFFFu << (32u - len)) : 0u;

		out->first = addr & mask;
		out->last = out->first | ~mask;
		return true;
	}

	if (*p == '-') {
		const char* after_dash;
		uint32_t last;

		p++;
		after_dash = p;

		/* "10.0.0.1-10.0.0.9" or the shorthand "10.0.0.1-9" */
		if (!parse_addr(&p, &last)) {
			uint32_t octet;

			p = after_dash;

			if (!parse_dec(&p, 255u, &octet))
				return false;

			if (*p != '\0')
				return false;

			last = (addr & 0xFFFFFF00u) | octet;
		}
		else if (*p != '\0') {
			return false;
		}

		if (last < addr)
			return false;

		out->first = addr;
		out->last = last;
		return true;
	}

	if (*p != '\0')
		return false;

	out->first = addr;
	out->last = addr;
	return true;
}
