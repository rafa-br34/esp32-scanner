#ifndef _INC_ESP32_SCANNER_THROTTLER
#define _INC_ESP32_SCANNER_THROTTLER

#include <stddef.h>
#include <stdint.h>

struct ctrl_throttler {
	size_t cycle_count;
	size_t cycle_frequency;
	size_t cycle_target;
	size_t batch_last;
	size_t batch_maximum;
};


#endif