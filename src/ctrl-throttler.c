#include <esp_cpu.h>
#include <esp_private/esp_clk.h>

#include "ctrl-throttler.h"

static inline size_t get_cycle_frequency_hz() {
	return (size_t)esp_clk_cpu_freq();
}
static inline size_t get_cycle_count() {
	return (size_t)esp_cpu_get_cycle_count();
}


void throttler_update(struct ctrl_throttler* throttler) {
	throttler->cycle_frequency = get_cycle_frequency_hz();
}

size_t throttler_next(struct ctrl_throttler* throttler) {
	size_t cycle_count = get_cycle_count();
	size_t cycles_taken = (cycle_count - throttler->cycle_count) / (throttler->batch_last | 1);
	throttler->cycle_count = cycle_count;

	size_t batch_size = cycles_taken / throttler->cycle_target;

	if (batch_size >= throttler->batch_maximum) {
		batch_size = throttler->batch_maximum;
	}

	throttler->batch_last = batch_size;
	return batch_size;
}

void throttler_set_target(struct ctrl_throttler* throttler, size_t target) {
}
