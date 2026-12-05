#ifndef _INC_ESP32_SCANNER_CRYPTO_BLAKE2S
#define _INC_ESP32_SCANNER_CRYPTO_BLAKE2S

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

typedef struct {
	uint8_t src_buffer[64];
	size_t src_index;

	uint32_t chained_state[8];
	uint32_t size_counter[2];
	size_t hash_size;
} blake2s_ctx_t;

bool blake2s_init(blake2s_ctx_t* ctx, size_t hash_size, const void* key_data, size_t key_size);
void blake2s_process(blake2s_ctx_t* ctx, const void* msg_data, size_t msg_size);
void blake2s_finalize(blake2s_ctx_t* ctx, void* out);

bool blake2s_quick(
	void* out,
	size_t hash_size,
	const void* key_data,
	size_t key_size,
	const void* msg_data,
	size_t msg_size
);


#endif