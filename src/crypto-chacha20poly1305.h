/*
 * Detached-tag XChaCha20-Poly1305 AEAD: HChaCha20 subkey derivation from
 * draft-irtf-cfrg-xchacha over the ChaCha20-Poly1305 core of RFC 8439.
 * The key is 32 bytes, the nonce 24 (16-byte salt, then 8 bytes that become
 * the IETF 96-bit nonce behind four zero bytes) and the tag 16.  Cipher and
 * plain may be the same buffer, and a failed decryption leaves the output
 * untouched.  This is a low-level primitive: a nonce must never repeat under
 * one key.
 */

#ifndef _INC_ESP32_SCANNER_CHACHA20POLY1305
#define _INC_ESP32_SCANNER_CHACHA20POLY1305

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CHACHA20POLY1305_KEY_SIZE   32
#define CHACHA20POLY1305_NONCE_SIZE 24 /* 16-byte salt || 4-byte counter || 4-byte context */
#define CHACHA20POLY1305_TAG_SIZE   16

bool chacha20poly1305_encrypt(
	const uint8_t key[CHACHA20POLY1305_KEY_SIZE],
	const uint8_t nonce[CHACHA20POLY1305_NONCE_SIZE],
	const void* aad,
	size_t aad_size,
	const void* plain,
	size_t plain_size,
	void* cipher,
	uint8_t tag[CHACHA20POLY1305_TAG_SIZE]
);

bool chacha20poly1305_decrypt(
	const uint8_t key[CHACHA20POLY1305_KEY_SIZE],
	const uint8_t nonce[CHACHA20POLY1305_NONCE_SIZE],
	const void* aad,
	size_t aad_size,
	const void* cipher,
	size_t cipher_size,
	const uint8_t tag[CHACHA20POLY1305_TAG_SIZE],
	void* plain
);

#endif
