#include <assert.h>
#include <esp_cpu.h>
#include <esp_rom_sys.h>
#include <esp_private/esp_clk.h>

#include "ctrl-throttler.h"

static inline size_t get_cycle_frequency_hz() {
	return (size_t)esp_clk_cpu_freq();
}
static inline size_t get_cycle_count() {
	return (size_t)esp_cpu_get_cycle_count();
}
static inline void sleep_microseconds(size_t time) {
	esp_rom_delay_us(time);
}

// Busy-waits for roughly `cycles` CPU cycles. The ROM delay only resolves whole
// microseconds, so it covers the bulk of the wait and the last microsecond is
// spun out on the cycle counter: truncating a short padding would let the rate
// drift above the target.
static void sleep_cycles(size_t cycles, size_t cycle_frequency) {
	const size_t cycles_per_microsecond = cycle_frequency / 1000000;
	const size_t start = get_cycle_count();

	if (cycles_per_microsecond == 0)
		return;

	const size_t whole_microseconds = cycles / cycles_per_microsecond;
	if (whole_microseconds > 1)
		sleep_microseconds(whole_microseconds - 1);

	size_t waited;
	do {
		waited = get_cycle_count() - start;
	} while (waited < cycles);
}


void throttler_init(struct ctrl_throttler* throttler, size_t target, size_t batch_min, size_t batch_max) {
	assert(throttler != NULL);

	throttler->prev_batch_time = get_cycle_count();
	throttler->prev_batch_size = 0;
	throttler->current_rate = 0.0f;

	throttler_set_batch_bounds(throttler, batch_min, batch_max);
	throttler_set_target(throttler, target);
}

void throttler_set_target(struct ctrl_throttler* throttler, size_t target) {
	assert(throttler != NULL);
	assert(target != 0);

	// assert() is compiled out on some builds, but a zero target would still be
	// a division by zero in throttler_next().
	throttler->target = target > 0 ? target : 1;
}

void throttler_set_batch_bounds(struct ctrl_throttler* throttler, size_t batch_min, size_t batch_max) {
	assert(throttler != NULL);

	if (batch_min == 0)
		batch_min = 1;

	if (batch_max < batch_min)
		batch_max = batch_min;

	throttler->batch_min = batch_min;
	throttler->batch_max = batch_max;
}

size_t throttler_next(struct ctrl_throttler* throttler) {
	assert(throttler != NULL);

	// The CPU frequency follows the power management state, so sample it here
	// rather than caching it: the target rate, the stall threshold and every
	// conversion below have to use the clock the cycles were counted with.
	const size_t cycle_frequency = get_cycle_frequency_hz();

	// Zero-initialised or otherwise uninitialised throttlers still have to be safe.
	if (throttler->target == 0)
		throttler->target = 1;

	// A zero-initialised throttler has no bounds yet, but a batch of 0 would
	// hang the caller.
	if (throttler->batch_min == 0) {
		throttler->batch_min = 1;

		if (throttler->batch_max < 1)
			throttler->batch_max = 1;
	}

	// Cycles per item at the current clock. One item can't take less than a
	// cycle, so a target above the cycle frequency means "as fast as the CPU
	// allows".
	size_t cycle_target = (size_t)((float)cycle_frequency / (float)throttler->target);
	if (cycle_target == 0)
		cycle_target = 1;

	const size_t now = get_cycle_count();

	// Nothing was measured yet: hand out the smallest batch, the one after it
	// is already sized from this batch's cost.
	if (throttler->prev_batch_size == 0) {
		throttler->prev_batch_time = now;
		throttler->prev_batch_size = throttler->batch_min;
		return throttler->batch_min;
	}

	// The counter wraps every ~27 seconds at 160MHz, unsigned subtraction keeps
	// the delta correct across the wrap.
	const size_t elapsed = now - throttler->prev_batch_time;
	const size_t prev_batch_size = throttler->prev_batch_size;

	// The caller stopped for over a second, so it was stalled rather than slow.
	// Forget the measurement and don't sleep: catching up would burst instead of
	// pacing.
	if (elapsed > cycle_frequency) {
		throttler->prev_batch_time = now;
		throttler->prev_batch_size = throttler->batch_min;
		throttler->current_rate = 0.0f;
		return throttler->batch_min;
	}

	// Pad the window until the batch that just ran consumed its full rate budget,
	// so the average rate stays at or below the target.
	const uint64_t budget = (uint64_t)cycle_target * prev_batch_size;
	size_t padding = 0;

	if (budget > elapsed) {
		padding = (size_t)(budget - elapsed);

		// Only targets below one item per second wait this long; stalling the
		// caller for longer than a second is worse than missing the target.
		if (padding > cycle_frequency)
			padding = cycle_frequency;

		sleep_cycles(padding, cycle_frequency);
	}

	// Rate achieved over the window that just closed, work plus padding.
	throttler->current_rate = (float)prev_batch_size * (float)cycle_frequency / (float)(elapsed + padding);

	// Size the next batch so that it consumes one item budget per item at the
	// measured pace: that is a single item while running at the target and grows
	// with the headroom, which keeps the number of calls and sleeps small without
	// changing the rate (the padding above absorbs the extra work).
	const size_t cycles_per_item = elapsed / prev_batch_size;
	size_t batch_size = cycle_target / (cycles_per_item > 0 ? cycles_per_item : 1);

	if (batch_size > throttler->batch_max)
		batch_size = throttler->batch_max;
	if (batch_size < throttler->batch_min)
		batch_size = throttler->batch_min;

	throttler->prev_batch_time = get_cycle_count();
	throttler->prev_batch_size = batch_size;

	return batch_size;
}
