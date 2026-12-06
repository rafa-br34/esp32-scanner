#ifndef _INC_ESP32_SCANNER_ENCAPSULATION
#define _INC_ESP32_SCANNER_ENCAPSULATION

#include "common.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto-xchacha20-poly1305.h"
#include "stack-ip.h"

#define ENCAP_SESSION_SALT_SIZE 16

typedef struct __attribute__((packed)) {
	uint16_t msg_size;
	uint32_t msg_index;
	uint8_t msg_reserved[10];
	uint8_t msg_tag[XCHACHA20_POLY1305_TAG_SIZE];
} encap_msg_hdr_t;

typedef struct {
	uint8_t tx_session_nonce[ENCAP_SESSION_SALT_SIZE];
	uint32_t tx_msg_count;

	uint8_t rx_session_nonce[ENCAP_SESSION_SALT_SIZE];
	uint32_t rx_msg_count;

	uint8_t session_key_curr[XCHACHA20_POLY1305_KEY_SIZE];
} encap_state_t;


#endif