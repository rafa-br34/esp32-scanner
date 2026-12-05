#ifndef _INC_ESP32_SCANNER_XCHACHA20_POLY1305
#define _INC_ESP32_SCANNER_XCHACHA20_POLY1305

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define XCHACHA20_POLY1305_KEY_SIZE   32
#define XCHACHA20_POLY1305_NONCE_SIZE 24
#define XCHACHA20_POLY1305_TAG_SIZE   16

bool xchacha20_poly1305_encrypt(
	const uint8_t key[XCHACHA20_POLY1305_KEY_SIZE],
	const uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE],
	const void* aad,
	size_t aad_size,
	const void* plaintext_data,
	size_t plaintext_size,
	uint8_t tag[XCHACHA20_POLY1305_TAG_SIZE],
	void* cipher_out
);

bool xchacha20_poly1305_decrypt(
	const uint8_t key[XCHACHA20_POLY1305_KEY_SIZE],
	const uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE],
	const void* aad,
	size_t aad_size,
	const void* cipher,
	size_t cipher_size,
	const uint8_t tag[XCHACHA20_POLY1305_TAG_SIZE],
	void* plaintext_out
);

#endif
