#include "crypto-xorshift.h"

#include <stdint.h>

#include <esp_random.h>

/*
 * XorShift128
 */

void xorshift128_init(xorshift128_state_t* state, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
	state->x[0] = a;
	state->x[1] = b;
	state->x[2] = c;
	state->x[3] = d;
}

uint32_t xorshift128(xorshift128_state_t* state) {
	uint32_t t = state->x[3];
	uint32_t s = state->x[0];

	state->x[3] = state->x[2];
	state->x[2] = state->x[1];
	state->x[1] = s;

	t ^= t << 11;
	t ^= t >> 8;
	return state->x[0] = t ^ s ^ (s >> 19);
}

/*
 * XorWow
 */

xorwow_state_t g_xorwow_state;

void xorwow_init(xorwow_state_t* state, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e) {
	state->x[0] = a;
	state->x[1] = b;
	state->x[2] = c;
	state->x[3] = d;
	state->x[4] = e;
	state->counter = 0;
}

void xorwow_hw_rng_init(xorwow_state_t* state) {
	esp_fill_random(state->x, sizeof(state->x));
	state->counter = 0;
}

uint32_t xorwow(xorwow_state_t* state) {
	uint32_t t = state->x[4];
	uint32_t s = state->x[0];

	state->x[4] = state->x[3];
	state->x[3] = state->x[2];
	state->x[2] = state->x[1];
	state->x[1] = s;

	t ^= t >> 2;
	t ^= t << 1;
	t ^= s ^ (s << 4);
	state->x[0] = t;
	state->counter += 362437;
	return t + state->counter;
}