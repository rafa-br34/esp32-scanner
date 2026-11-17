#ifndef _INC_ESP32_SCANNER_IPV4RANGE
#define _INC_ESP32_SCANNER_IPV4RANGE

#include "common.h"
#include "stack-ip.h"

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*
 * IPv4 range iterator.
 *
 * The configuration is a list of inclusive [first, last] ranges (a CIDR block
 * is one such range; see ipv4range_spec_parse).  At init time they are sorted,
 * merged, deduplicated, and stored in whichever representation is smallest for
 * this particular set.  The hot call is:
 *
 *     uint32_t ipv4range_select(const ipv4range_t* pr, uint32_t index);
 *
 * which returns the index-th smallest address of the configured set as a
 * **host-order** uint32_t: a monotone bijection onto the set, every address
 * exactly once for index in [0, count).  The scan order is randomised by the
 * caller (shuffle the index, e.g. with blackrock), so no permutation is stored.
 *
 * Byte order matters here.  ipv4_addr_t.u32 holds what lwIP's ip4_addr_t.addr
 * holds - network order - and range arithmetic in that order is wrong (on a
 * little-endian part 1.0.0.0 reads as 0x00000001 while 0.0.0.1 reads as
 * 0x01000000).  Everything in this file is host order; use
 * ipv4range_select_addr() to get the wire/struct form.
 *
 *     ipv4range_spec_t specs[] = {{0x0A000000, 0x0AFFFFFF}};   // 10.0.0.0/8
 *     ipv4range_t pr;
 *
 *     if (!ipv4range_init(&pr, specs, 1))
 *             return false;                     // too fragmented, or OOM
 *     uint64_t n = ipv4range_count(&pr);        // u64: 0.0.0.0/0 is 2^32
 *     for (uint64_t i = 0; i < n; i++) {
 *             ipv4_addr_t a;
 *             ipv4range_select_addr(&pr, (uint32_t)i, &a);
 *             ...
 *     }
 *     ipv4range_free(&pr);
 *
 * Footprint: 40 bytes (one contiguous range) up to ~4.1 KiB.  There is no
 * bitmap fallback - a 2^32-address bitmap would be 512 MiB - so the number of
 * *ranges* is the bound: a configuration with more than IPV4RANGE_MAX_RUNS
 * runs is rejected by init rather than silently allocating.
 *
 * index is uint32_t because that is exactly the address space width (2^32
 * addresses, like u16 for ports).  count is exposed as uint64_t because the
 * full address space has 2^32 addresses, which does not fit in uint32_t - the
 * same trap as uint16_t port_count.  Store count as "count - 1" internally so
 * the full space is representable without 64-bit arithmetic.
 */

#define IPV4RANGE_MAX_RUNS         512u /* 512 * 8 B = 4 KiB of run tables */
#define IPV4RANGE_DENSE_MAX        512u /* 512 * 4 B = 2 KiB of sorted addresses */
#define IPV4RANGE_LINEAR_MAX_PROBE 16u

typedef struct {
	uint32_t first;
	uint32_t last;
} ipv4range_spec_t;

typedef enum {
	IPV4RANGE_EMPTY = 0,   /* nothing configured */
	IPV4RANGE_SINGLE,      /* one contiguous run, O(1) */
	IPV4RANGE_SINGLE_HOLE, /* all but one contiguous run, O(1) */
	IPV4RANGE_DENSE,       /* sorted uint32_t[] of the addresses */
	IPV4RANGE_RUNS,        /* cum[]+g[] tables, branchless bisect */
	IPV4RANGE_RUNS_LINEAR, /* same tables, short linear walk */
	IPV4RANGE_RUNS_HOLE,   /* tables over the excluded addresses */
} ipv4range_mode_t;

typedef struct {
	ipv4range_mode_t mode;
	uint32_t count_m1; /* count - 1; 0xFFFFFFFF means 2^32 addresses */
	uint16_t run_count;
	uint16_t reserved;
	uint32_t single_first; /* SINGLE / SINGLE_HOLE payload */
	uint32_t hole_count;   /* excluded addresses, HOLE modes */

	union {
		struct {
			/* a hit is addr = index + value[found]:
			 *   forward: key = cum[i] (searched), value = g[i]
			 *   holes  : key = g[i]   (searched), value = cum[i]
			 *   linear : key = first[i], value = len[i] */
			uint32_t* key;
			uint32_t* value;
		} runs;
		uint32_t* ports; /* DENSE */
	} u;
} ipv4range_t;


/* Sorts/merges the specs and picks a representation.  False on OOM or when the
 * configuration needs more than IPV4RANGE_MAX_RUNS ranges. */
bool ipv4range_init(ipv4range_t* pr, const ipv4range_spec_t* specs, size_t spec_count);

/* index in [0, count) -> index-th smallest address, host byte order. */
uint32_t ipv4range_select(const ipv4range_t* pr, uint32_t index);

/* Same, written as the project's network-order address type. */
void ipv4range_select_addr(const ipv4range_t* pr, uint32_t index, ipv4_addr_t* out);

/* Number of configured addresses, 0..2^32. */
uint64_t ipv4range_count(const ipv4range_t* pr);

/* Bytes owned by this iterator, including sizeof(ipv4range_t). */
size_t ipv4range_bytes(const ipv4range_t* pr);

void ipv4range_free(ipv4range_t* pr);

/*
 * "10.0.0.0/8", "192.168.1.0" (/32), "10.0.0.1-10.0.0.9" or "10.0.0.1-9".
 * Host bits in a CIDR block are masked off.  Returns false on malformed input.
 */
bool ipv4range_spec_parse(const char* text, ipv4range_spec_t* out);

#endif
