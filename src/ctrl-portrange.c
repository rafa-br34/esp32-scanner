#include "ctrl-portrange.h"

#include <stdlib.h>
#include <string.h>

#define PORT_SPAN        65536u
#define RANK_BLOCKS      256u /* one rank entry per 256-bit block */
#define RANK_WORDS       4u
#define BITMAP_BYTES     (1024u * 8u + RANK_BLOCKS * 2u)
#define LINEAR_MAX_PROBE 16u /* E[probes] below which a linear scan wins */

/*
 * A run table needs 4 bytes per run, a sorted array 2 bytes per port,
 * the bitmap is a flat 8704 bytes.  A run table is only preferred when it is at
 * least twice as small, because the array lookup is one load while the run
 * table costs log2(runs) dependent loads (or a short linear scan when the set
 * is front-loaded).
 */

enum plan {
	PLAN_EMPTY = 0,
	PLAN_SINGLE,
	PLAN_SINGLE_HOLE,
	PLAN_DENSE,
	PLAN_RUNS,        /* forward run table, binary search */
	PLAN_RUNS_LINEAR, /* forward run table, short linear scan */
	PLAN_RUNS_HOLE,   /* run table of the excluded ports */
	PLAN_BITMAP
};

static uint32_t popcount64(uint64_t x) {
	/* On Xtensa this is a libgcc call (~35 cycles).  It is only reached from
	 * PLAN_BITMAP, i.e. for sets too fragmented for anything cheaper; if that
	 * mode ever shows up in a profile, swap in a 256-byte LUT. */
	return (uint32_t)__builtin_popcountll(x);
}

/*
 * Number of entries a[0..count-1] with a[i] <= key, for a non-decreasing array.
 * Branchless binary lifting: ~2-3 cycles per probe versus ~6 for a branchy
 * binary search, because every probe of the latter is an unpredictable branch.
 */
static uint32_t count_le(const uint16_t* a, uint32_t count, uint32_t key) {
	uint32_t k = 0;
	uint32_t step = count ? (1u << (31 - (uint32_t)__builtin_clz(count))) : 0u;

	while (step) {
		uint32_t j = k + step; /* candidate count, in 1..count */
		uint32_t jj = (j <= count) ? j : count;
		k = ((j <= count) && (a[jj - 1] <= key)) ? j : k;
		step >>= 1;
	}
	return k;
}

static int spec_compare(const void* a, const void* b) {
	const port_range_spec_t* x = (const port_range_spec_t*)a;
	const port_range_spec_t* y = (const port_range_spec_t*)b;
	return (x->first > y->first) - (x->first < y->first);
}

/* Number of maximal gaps between the merged runs, i.e. the ports that are *not*
 * in the set.  Only used to decide whether encoding the holes is cheaper and to
 * size the table; the table itself is filled by fill_holes() in one pass. */
static uint32_t count_holes(const port_range_spec_t* runs, uint32_t count) {
	uint32_t holes = 0;
	uint32_t cursor = 0;

	for (uint32_t i = 0; i < count; i++) {
		if (runs[i].first > cursor)
			holes++;
		cursor = (uint32_t)runs[i].last + 1u;
	}
	if (cursor < PORT_SPAN)
		holes++;

	return holes;
}

static bool alloc_run_tables(port_range_t* pr, uint32_t count) {
	pr->u.runs.key = (uint16_t*)malloc((size_t)count * sizeof(uint16_t));
	pr->u.runs.value = (uint16_t*)malloc((size_t)count * sizeof(uint16_t));
	return pr->u.runs.key != NULL && pr->u.runs.value != NULL;
}

/* forward run table: key[i] = cum[i], value[i] = g[i], and opt. linear layout */
static void fill_forward(port_range_t* pr, const port_range_spec_t* runs, uint32_t count, bool linear) {
	uint32_t cum = 0;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t len = (uint32_t)runs[i].last - runs[i].first + 1u;
		if (linear) {
			pr->u.runs.key[i] = runs[i].first;
			pr->u.runs.value[i] = (uint16_t)len;
		}
		else {
			pr->u.runs.key[i] = (uint16_t)cum;
			pr->u.runs.value[i] = (uint16_t)((uint32_t)runs[i].first - cum);
		}
		cum += len;
	}
}

/* dual run table: key[i] = g[i] (searched), value[i] = cum[i] (added on a hit).
 *
 * Fills both tables in a single pass over the forward runs, so the returned
 * count is exactly the number of entries written; `run_count` is then always
 * backed by initialized memory.  (Filling from a separately counted list makes
 * the buffer's initialization depend on two calls agreeing, which no static
 * analyzer and no reader can verify.)
 *
 * Never writes more than `cap` entries: a set of k runs has at most k + 1 gaps. */
static uint32_t fill_holes(port_range_t* pr, const port_range_spec_t* runs, uint32_t count, uint32_t cap) {
	uint32_t cum = 0;    /* holes counted so far */
	uint32_t cursor = 0; /* first port not yet classified */
	uint32_t k = 0;

	for (uint32_t i = 0; i < count && k < cap; i++) {
		if (runs[i].first > cursor) {
			pr->u.runs.key[k] = (uint16_t)(cursor - cum);
			pr->u.runs.value[k] = (uint16_t)cum;
			cum += (uint32_t)runs[i].first - cursor;
			k++;
		}
		cursor = (uint32_t)runs[i].last + 1u;
	}

	if (cursor < PORT_SPAN && k < cap) {
		pr->u.runs.key[k] = (uint16_t)(cursor - cum);
		pr->u.runs.value[k] = (uint16_t)cum;
		cum += PORT_SPAN - cursor;
		k++;
	}

	pr->hole_count = (uint16_t)cum;
	return k;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
bool port_range_init(port_range_t* pr, const port_range_spec_t* specs, size_t spec_count) {
	memset(pr, 0, sizeof(*pr)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)


	if (!specs || spec_count == 0)
		return true;

	port_range_spec_t* merged =
		(port_range_spec_t*)malloc(spec_count * sizeof(port_range_spec_t));
	if (!merged)
		return false;

	for (size_t i = 0; i < spec_count; i++) {
		uint16_t a = specs[i].first;
		uint16_t b = specs[i].last;
		if (a > b) { /* tolerate inverted input */
			uint16_t t = a;
			a = b;
			b = t;
		}
		merged[i].first = a;
		merged[i].last = b;
	}
	qsort(merged, spec_count, sizeof(port_range_spec_t), spec_compare);

	/* merge overlapping and adjacent ranges in place */
	uint32_t count = 0;
	for (size_t i = 0; i < spec_count; i++) {
		if (count && (uint32_t)merged[i].first <= (uint32_t)merged[count - 1].last + 1u) {
			if (merged[i].last > merged[count - 1].last)
				merged[count - 1].last = merged[i].last;
			continue;
		}
		merged[count++] = merged[i];
	}

	if (count == 0) {
		free(merged);
		return true;
	}

	uint32_t ports = 0;

	for (uint32_t i = 0; i < count; i++)
		ports += (uint32_t)merged[i].last - merged[i].first + 1u;

	pr->port_count = ports;

	/* ---- pick the representation ------------------------------------- */
	uint32_t holes = count_holes(merged, count);
	uint32_t cost_runs = 4u * count;
	uint32_t cost_holes = 4u * holes;
	uint32_t cost_dense = 2u * ports;
	bool use_holes = cost_holes < cost_runs;
	uint32_t best_runs = use_holes ? cost_holes : cost_runs;

	enum plan chosen;
	if (count == 1)
		chosen = PLAN_SINGLE;
	else if (holes == 1)
		chosen = PLAN_SINGLE_HOLE;
	else if (best_runs * 2u <= cost_dense && best_runs <= BITMAP_BYTES)
		chosen = use_holes ? PLAN_RUNS_HOLE : PLAN_RUNS;
	else if (cost_dense <= BITMAP_BYTES)
		chosen = PLAN_DENSE;
	else if (best_runs <= BITMAP_BYTES)
		chosen = use_holes ? PLAN_RUNS_HOLE : PLAN_RUNS;
	else
		chosen = PLAN_BITMAP;


	/* a front-loaded set is cheaper to walk than to bisect */
	if (chosen == PLAN_RUNS) {
		uint64_t probe_cost = 0;
		for (uint32_t i = 0; i < count; i++)
			probe_cost += (uint64_t)i * ((uint32_t)merged[i].last - merged[i].first + 1u);

		if (probe_cost <= (uint64_t)LINEAR_MAX_PROBE * ports)
			chosen = PLAN_RUNS_LINEAR;
	}

	/* ---- build it ----------------------------------------------------- */
	bool ok = true;

	switch (chosen) {
		case PLAN_SINGLE:
			pr->mode = PORT_RANGE_SINGLE;
			pr->single_first = merged[0].first;
			pr->run_count = 1;
			break;

		case PLAN_SINGLE_HOLE: {
			/* one gap and at least two runs.  Adjacent runs are always merged,
			 * so two runs produce exactly one gap and three runs produce at
			 * least two: the gap is what lies between the two runs.  (A single
			 * run with one gap is PLAN_SINGLE and was handled above.) */
			uint32_t first = (uint32_t)merged[0].last + 1u;
			uint32_t last = (uint32_t)merged[1].first - 1u;

			pr->mode = PORT_RANGE_SINGLE_HOLE;
			pr->single_first = (uint16_t)first;
			pr->hole_count = (uint16_t)(last - first + 1u);
			pr->run_count = (uint16_t)count;
			break;
		}

		case PLAN_DENSE:
			pr->mode = PORT_RANGE_DENSE;
			pr->run_count = (uint16_t)count;
			pr->u.ports = (uint16_t*)malloc((size_t)ports * sizeof(uint16_t));
			if (!pr->u.ports) {
				ok = false;
				break;
			}
			{
				uint32_t k = 0;
				for (uint32_t i = 0; i < count; i++)
					for (uint32_t p = merged[i].first; p <= merged[i].last; p++)
						pr->u.ports[k++] = (uint16_t)p;
			}
			break;

		case PLAN_RUNS:
		case PLAN_RUNS_LINEAR:
			pr->mode = (chosen == PLAN_RUNS) ? PORT_RANGE_RUNS : PORT_RANGE_RUNS_LINEAR;
			pr->run_count = (uint16_t)count;
			if (!alloc_run_tables(pr, count)) {
				ok = false;
				break;
			}
			fill_forward(pr, merged, count, chosen == PLAN_RUNS_LINEAR);
			break;

		case PLAN_RUNS_HOLE:
			pr->mode = PORT_RANGE_RUNS_HOLE;

			if (!alloc_run_tables(pr, holes)) {
				ok = false;
				break;
			}

			pr->run_count = (uint16_t)fill_holes(pr, merged, count, holes);
			break;

		case PLAN_BITMAP:
			/* Safe for every set: port_count == 65536 means no holes, which
			 * already resolved to PLAN_SINGLE, so every rank entry fits u16. */
			pr->mode = PORT_RANGE_BITMAP;
			pr->u.bitmap.words = (uint64_t*)calloc(1024u, sizeof(uint64_t));
			pr->u.bitmap.rank = (uint16_t*)calloc(RANK_BLOCKS, sizeof(uint16_t));
			if (!pr->u.bitmap.words || !pr->u.bitmap.rank) {
				ok = false;
				break;
			}
			for (uint32_t i = 0; i < count; i++)
				for (uint32_t p = merged[i].first; p <= merged[i].last; p++)
					pr->u.bitmap.words[p >> 6] |= 1ull << (p & 63u);
			{
				uint32_t acc = 0;
				for (uint32_t b = 0; b < RANK_BLOCKS; b++) {
					pr->u.bitmap.rank[b] = (uint16_t)acc;
					for (uint32_t k = 0; k < RANK_WORDS; k++)
						acc += popcount64(pr->u.bitmap.words[b * RANK_WORDS + k]);
				}
			}
			break;

		default:
			pr->mode = PORT_RANGE_EMPTY;
			break;
	}

	free(merged);
	if (!ok)
		port_range_free(pr);
	return ok;
}

uint16_t port_range_select(const port_range_t* pr, uint16_t index) {
	switch (pr->mode) {
		case PORT_RANGE_SINGLE:
			return (uint16_t)(pr->single_first + index);

		case PORT_RANGE_SINGLE_HOLE:
			return (index < pr->single_first) ? index
											  : (uint16_t)(index + pr->hole_count);

		case PORT_RANGE_DENSE:
			return pr->u.ports[index];

		case PORT_RANGE_RUNS_LINEAR: {
			uint32_t m = index;

			for (uint32_t i = 0;; i++) {
				uint32_t len = pr->u.runs.value[i];

				if (m < len)
					return (uint16_t)(pr->u.runs.key[i] + m);

				m -= len;
			}
		}

		case PORT_RANGE_RUNS: {
			uint32_t k = count_le(pr->u.runs.key, pr->run_count, index);
			return (uint16_t)(index + pr->u.runs.value[k - 1]);
		}

		case PORT_RANGE_RUNS_HOLE: {
			uint32_t k = count_le(pr->u.runs.key, pr->run_count, index);
			return (uint16_t)(index + ((k < pr->run_count) ? pr->u.runs.value[k] : pr->hole_count));
		}

		case PORT_RANGE_BITMAP: {
			uint32_t m = index;
			uint32_t b = count_le(pr->u.bitmap.rank, RANK_BLOCKS, m) - 1u;

			const uint64_t* w = &pr->u.bitmap.words[b * RANK_WORDS];
			m -= pr->u.bitmap.rank[b];
			for (uint32_t k = 0; k < RANK_WORDS; k++) {
				uint32_t pc = popcount64(w[k]);
				if (m < pc) {
					uint64_t x = w[k];

					while (m--)
						x &= x - 1u;

					return (uint16_t)(b * 256u + k * 64u + (uint32_t)__builtin_ctzll(x));
				}
				m -= pc;
			}
			return 0;
		}

		default:
			return 0;
	}
}

size_t port_range_bytes(const port_range_t* pr) {
	size_t bytes = sizeof(*pr);

	switch (pr->mode) {
		case PORT_RANGE_DENSE:
			bytes += (size_t)pr->port_count * sizeof(uint16_t);
			break;
		case PORT_RANGE_RUNS:
		case PORT_RANGE_RUNS_LINEAR:
		case PORT_RANGE_RUNS_HOLE:
			bytes += (size_t)pr->run_count * 2u * sizeof(uint16_t);
			break;
		case PORT_RANGE_BITMAP:
			bytes += BITMAP_BYTES;
			break;
		default:
			break;
	}
	return bytes;
}

void port_range_free(port_range_t* pr) {
	switch (pr->mode) {
		case PORT_RANGE_DENSE:
			free(pr->u.ports);
			break;
		case PORT_RANGE_RUNS:
		case PORT_RANGE_RUNS_LINEAR:
		case PORT_RANGE_RUNS_HOLE:
			free(pr->u.runs.key);
			free(pr->u.runs.value);
			break;
		case PORT_RANGE_BITMAP:
			free(pr->u.bitmap.words);
			free(pr->u.bitmap.rank);
			break;
		default:
			break;
	}
	memset(pr, 0, sizeof(*pr)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
}
