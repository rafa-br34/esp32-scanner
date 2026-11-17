#ifndef _INC_ESP32_SCANNER_XORSHIFT
#define _INC_ESP32_SCANNER_XORSHIFT

#include <stddef.h>
#include <stdint.h>


// Tested with Espressif's GCC 14.2 (xtensa-esp32-elf / riscv32-esp-elf,
// -Og/-Os/-O2): at -Os/-O2 GCC folds the skip loop into the same code as a
// hand-written `do { v = prng(); } while (v == a || v == b);` (contiguous
// values collapse into one range check). At -Og it does not, and
// PRNG_ONLY_VALS copies its value array to the stack.
#define PRNG_SKIP_VAL(var, prng, state, skip) \
	do { (var) = (prng)((state)); } while ((var) == (skip))
#define PRNG_SKIP_VALS(type, var, prng, state, ...)                                                    \
	do {                                                                                               \
		const type _prng_skip_vals_array_values[] = {__VA_ARGS__};                                     \
		const size_t _prng_skip_vals_array_size = sizeof(_prng_skip_vals_array_values) / sizeof(type); \
		while (1) {                                                                                    \
			(var) = (prng)((state));                                                                   \
			size_t _prng_skip_vals_idx = 0;                                                            \
			for (; _prng_skip_vals_idx < _prng_skip_vals_array_size; _prng_skip_vals_idx++)            \
				if (_prng_skip_vals_array_values[_prng_skip_vals_idx] == (var)) break;                 \
			if (_prng_skip_vals_idx == _prng_skip_vals_array_size) break;                              \
		}                                                                                              \
	} while (0)
#define PRNG_ONLY_VALS(type, var, prng, state, ...)                                                    \
	do {                                                                                               \
		const type _prng_only_vals_array_values[] = {__VA_ARGS__};                                     \
		const size_t _prng_only_vals_array_size = sizeof(_prng_only_vals_array_values) / sizeof(type); \
		(var) = _prng_only_vals_array_values[(prng)((state)) % _prng_only_vals_array_size];            \
	} while (0)
#define PRNG_XORSHIFT32(x) \
	do {                   \
		(x) ^= (x) << 13;  \
		(x) ^= (x) >> 17;  \
		(x) ^= (x) << 5;   \
	} while (0)


typedef struct {
	uint32_t x[4];
} xorshift128_state_t;

void xorshift128_init(xorshift128_state_t* state, uint32_t a, uint32_t b, uint32_t c, uint32_t d);
uint32_t xorshift128(xorshift128_state_t* state);


typedef struct {
	uint32_t x[5];
	uint32_t counter;
} xorwow_state_t;

void xorwow_init(xorwow_state_t* state, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e);
uint32_t xorwow(xorwow_state_t* state);


static inline uint32_t xorshift32(uint32_t* state) {
	uint32_t x = *state;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*state = x;
	return x;
}

#endif