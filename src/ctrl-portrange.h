#ifndef _INC_ESP32_SCANNER_PORTRANGE
#define _INC_ESP32_SCANNER_PORTRANGE

#include "common.h"

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*
 * Port range iterator.
 *
 * The configuration is a list of inclusive [first, last] ranges.  At init time
 * they are sorted, merged, deduplicated, and stored in whichever of five
 * representations has the smallest footprint for this particular set.  The
 * hot call is:
 *
 *     uint16_t port_range_select(const port_range_t* pr, uint16_t index);
 *
 * which returns the index-th smallest port of the configured set, i.e. a
 * monotone bijection onto it: every configured port is returned exactly once
 * for index in [0, port_count), in ascending order.
 *
 * Randomizing the scan order is the caller's job (shuffle the *index*, e.g.
 * with blackrock32_t), so this file never needs to store a permutation.
 *
 *     port_range_spec_t specs[] = {{1, 1024}, {3306, 3306}, {8080, 8080}};
 *     port_range_t pr;
 *
 *     if (!port_range_init(&pr, specs, 3))
 *             return false;                     // out of memory
 *     for (uint32_t i = 0; i < pr.port_count; i++) {
 *             uint16_t port = port_range_select(&pr, (uint16_t)i);
 *             ...
 *     }
 *     port_range_free(&pr);
 *
 * Footprint: 32 bytes to 8.7 KiB depending on the shape of the set (the
 * cheapest mode is one (start, len) pair plus the handle; a contiguous
 * configuration costs nothing beyond that).  Nothing here is a 65536-entry
 * table: the largest mode is a bitmap that only appears when the set is so
 * fragmented that the information-theoretic optimum for a 65536-port universe
 * is itself ~8 KiB.
 *
 * port_count is 32-bit on purpose: a "0-65535" configuration has 65536 ports
 * and a uint16_t count would silently wrap to zero.  Consequently the caller's
 * loop counter must be wider than uint16_t as well (the index argument itself
 * stays uint16_t and covers all 65536 values).
 */

typedef struct {
	uint16_t first;
	uint16_t last;
} port_range_spec_t;

typedef enum {
	PORT_RANGE_EMPTY = 0,   /* no ports configured */
	PORT_RANGE_SINGLE,      /* one contiguous run, O(1) */
	PORT_RANGE_SINGLE_HOLE, /* everything except one contiguous run, O(1) */
	PORT_RANGE_DENSE,       /* sorted port array, 2 B/port, O(1) */
	PORT_RANGE_RUNS,        /* run table, 4 B/run, O(log runs) */
	PORT_RANGE_RUNS_LINEAR, /* run table, 4 B/run, short linear scan */
	PORT_RANGE_RUNS_HOLE,   /* run table of the *excluded* ports, O(log holes) */
	PORT_RANGE_BITMAP,      /* 8 KiB bitmap + 512 B rank, O(log 256) + popcount */
} port_range_mode_t;

typedef struct {
	port_range_mode_t mode;
	uint32_t port_count;   /* 0..65536 */
	uint16_t run_count;    /* runs stored in `u.runs`, 0..32769 */
	uint16_t single_first; /* SINGLE / SINGLE_HOLE payload */
	uint16_t hole_count;   /* |complement|, HOLE modes only */

	union {
		struct {
			/* key/value depend on the mode:
			 *   forward runs: key = cum[i] = ports in runs [0,i)
			 *                 value = g[i]   = runs[i].first - cum[i]
			 *   holes        : key = g[i]     (monotone, searched)
			 *                 value = cum[i]   (added on a hit)
			 *   linear       : key = runs[i].first, value = runs[i].len
			 * Either way a hit is: port = index + value[i]. */
			uint16_t* key;
			uint16_t* value;
		} runs;
		uint16_t* ports; /* DENSE: the ports themselves */
		struct {
			uint64_t* words; /* 8 KiB, 65536 bits */
			uint16_t* rank;  /* 512 B, one per 256-bit block */
		} bitmap;
	} u;
} port_range_t;


/* Sorts/merges the specs and picks a representation. Returns false on OOM. */
bool port_range_init(port_range_t* pr, const port_range_spec_t* specs, size_t spec_count);

/* index in [0, port_count) -> the index-th smallest configured port. */
uint16_t port_range_select(const port_range_t* pr, uint16_t index);

/* Bytes owned by this iterator, including sizeof(port_range_t). */
size_t port_range_bytes(const port_range_t* pr);

void port_range_free(port_range_t* pr);

#endif
