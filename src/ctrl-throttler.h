#ifndef _INC_ESP32_SCANNER_THROTTLER
#define _INC_ESP32_SCANNER_THROTTLER

#include <stddef.h>
#include <stdint.h>

/*
 * Cycle-count paced rate limiter.
 *
 * The caller emits items (e.g. SYN frames) in batches: throttler_next() says
 * how many items may be emitted right now and busy-waits first whenever the
 * previous batch finished ahead of the target, so the average rate stays at or
 * below it. Measurements use esp_cpu_get_cycle_count(), the cheapest monotonic
 * clock on the ESP32, and the throttler runs once per batch instead of once per
 * item.
 *
 * The CPU clock is sampled on every throttler_next() call instead of being kept
 * in the throttler, so the rate does not move when power management changes the
 * CPU frequency.
 *
 *	struct ctrl_throttler throttler;
 *	throttler_init(&throttler, 10000, 1, 512); // <= 10k items/s, 1..512 per batch
 *	for (;;) {
 *		for (size_t i = throttler_next(&throttler); i > 0; i--)
 *			emit_item();
 *	}
 *
 * The caller must emit exactly the number of items throttler_next() returned,
 * otherwise the measured rate stops matching the work that was actually done.
 */
struct ctrl_throttler {
	size_t prev_batch_time; // Cycle count once the previous batch window closed
	size_t prev_batch_size; // Items emitted in the previous batch window

	size_t target;      // Target items per second
	float current_rate; // Measured items per second over the last window

	size_t batch_min; // Smallest batch handed out, at least 1
	size_t batch_max; // Largest batch handed out, at least batch_min
};


// Prepares a throttler to emit at most `target` items per second, in batches of
// `batch_min` to `batch_max` items (batch_min is raised to 1).
void throttler_init(struct ctrl_throttler* throttler, size_t target, size_t batch_min, size_t batch_max);

// Changes the maximum rate, in items per second, of an initialised throttler.
void throttler_set_target(struct ctrl_throttler* throttler, size_t target);

// Changes the batch bounds of an initialised throttler.
void throttler_set_batch_bounds(struct ctrl_throttler* throttler, size_t batch_min, size_t batch_max);

// Returns how many items the caller may emit now. Blocks for as long as needed
// to hold the average rate at or below the target, and never returns 0.
size_t throttler_next(struct ctrl_throttler* throttler);

#endif
