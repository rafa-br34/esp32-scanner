#ifndef _INC_ESP32_SCANNER_XXHASH32
#define _INC_ESP32_SCANNER_XXHASH32

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
	uint32_t acc[4];

	uint8_t src_buffer[16];
	size_t src_index;

	uint32_t seed;
	uint32_t total_size;
	bool large_len;
} xxhash32_ctx_t;


bool xxhash32_init(xxhash32_ctx_t* ctx, uint32_t seed);
void xxhash32_process(xxhash32_ctx_t* ctx, const void* msg_data, size_t msg_size);
uint32_t xxhash32_finalize(xxhash32_ctx_t* ctx);

uint32_t xxhash32_quick(const void* msg_data, size_t msg_size, uint32_t seed);

#endif
