#ifndef _INC_ESP32_SCANNER_IPV6RANGE
#define _INC_ESP32_SCANNER_IPV6RANGE

#include "common.h"
#include "stack-ip.h"

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*
 * IPv6 range iterator.
 *
 * Same contract as ctrl-portrange / ctrl-ipv4range:
 *
 *     void ipv6range_select(const ipv6range_t* pr, uint64_t index, ipv6_addr_t* out);
 *
 * returns the index-th smallest address of the configured set, every address
 * exactly once, ascending.  Addresses are written in network byte order (the
 * wire form), which is what ipv6_addr_t is for.
 *
 * Deliberately no __int128: 32-bit targets generally do not provide it (clang
 * refuses it on i386, and GCC only has it where the target has a 128-bit
 * integer mode).  Everything here is 32-bit words plus uint64_t, and the only
 * 64-bit operations in the hot path are an add and a compare - no multiply, no
 * divide, so no libgcc calls.
 *
 * Addresses are handled as four big-endian u32 words (word[0] holds the first
 * 32 bits of the textual form), which is why the spec type looks like it does:
 *
 *     ipv6range_spec_t specs[1];
 *     ipv6range_spec_parse("2001:db8::/32", &specs[0]);
 *
 *     ipv6range_t pr;
 *     if (!ipv6range_init(&pr, specs, 1))
 *             return false;
 *     uint64_t last = ipv6range_count_m1(&pr);
 *     for (uint64_t i = 0;; i++) {
 *             ipv6_addr_t a;
 *             ipv6range_select(&pr, i, &a);
 *             if (i == last) break;            // count can be 2^64
 *     }
 *     ipv6range_free(&pr);
 *
 * Limits: the set must hold at most 2^64 addresses (so a single /64 or longer
 * prefix, or any list totalling at most 2^64).  Shorter prefixes are sampling
 * domains, not enumerable sets: init rejects them, and the caller samples with
 * `addr = prefix | random host bits` (no arithmetic needed at all).  The count
 * is exposed as "count - 1" so that exactly 2^64 is representable.
 *
 * Footprint: 40 bytes (one prefix) up to ~3.1 KiB: 24 bytes per run (16 for the
 * base address + 8 for the running count), 128 runs max.
 */

#define IPV6RANGE_MAX_RUNS 128u /* 128 * 24 B = 3 KiB of run tables */

typedef struct {
	uint32_t first[4]; /* big-endian 32-bit words, host order */
	uint32_t last[4];
} ipv6range_spec_t;

typedef enum {
	IPV6RANGE_EMPTY = 0, /* nothing configured */
	IPV6RANGE_SINGLE,    /* one contiguous run, O(1) */
	IPV6RANGE_RUNS,      /* base[]+cum[] tables, branchless bisect */
} ipv6range_mode_t;

typedef struct {
	ipv6range_mode_t mode;
	uint16_t run_count;
	uint16_t reserved;
	uint64_t count_m1; /* addresses - 1 (0xFFFF..FF means 2^64) */
	uint32_t single_first[4];

	/* runs: base[i] is the first address of run i, cum[i] how many addresses
	 * precede it.  A hit is base[i] + (index - cum[i]). */
	uint32_t* base; /* run_count * 4 words */
	uint64_t* cum;  /* run_count entries */
} ipv6range_t;


/* Sorts/merges the specs and picks a representation.  False on OOM, on a set
 * larger than 2^64 addresses, or on more than IPV6RANGE_MAX_RUNS ranges. */
bool ipv6range_init(ipv6range_t* pr, const ipv6range_spec_t* specs, size_t spec_count);

/* index in [0, count) -> index-th smallest address, network byte order. */
void ipv6range_select(const ipv6range_t* pr, uint64_t index, ipv6_addr_t* out);

/* Number of configured addresses minus one (2^64 is representable as 0xFFFF..). */
uint64_t ipv6range_count_m1(const ipv6range_t* pr);

/* Bytes owned by this iterator, including sizeof(ipv6range_t). */
size_t ipv6range_bytes(const ipv6range_t* pr);

void ipv6range_free(ipv6range_t* pr);

/* "2001:db8::/32", "::1", "fe80::1-fe80::9".  Host bits in a CIDR block are
 * masked off.  Returns false on malformed input. */
bool ipv6range_spec_parse(const char* text, ipv6range_spec_t* out);

#endif
