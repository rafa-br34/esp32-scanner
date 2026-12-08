#ifndef _INC_ESP32_SCANNER_ENCAPSULATION
#define _INC_ESP32_SCANNER_ENCAPSULATION

#include "common.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto-common.h"
#include "crypto-xchacha20-poly1305.h"
#include "crypto-blake2s.h"
#include "stack-ip.h"

#define ENCAP_KEY_SIZE       XCHACHA20_POLY1305_KEY_SIZE
#define ENCAP_NONCE_SIZE     16
#define ENCAP_FRAME_MAX_SIZE 4096
#define ENCAP_FRAME_HDR_SIZE 32
#define ENCAP_MSG_MAX_SIZE   (ENCAP_FRAME_MAX_SIZE - ENCAP_FRAME_HDR_SIZE)
#define ENCAP_MSG_MAX_COUNT  (UINT32_MAX - 4096)

typedef struct __attribute__((packed)) {
	uint16_t msg_size;
	uint32_t msg_index;
	uint8_t msg_reserved[10];
	uint8_t msg_tag[XCHACHA20_POLY1305_TAG_SIZE];
} encap_msg_hdr_t;

typedef enum {
	ENCAP_DIR_SRC_TO_DST = 1,
	ENCAP_DIR_DST_TO_SRC = 2
} encap_msg_dir_t;

typedef enum {
	ENCAP_RES_OKAY,
	ENCAP_RES_INVALID,
	ENCAP_RES_RECONNECT
} encap_result_t;

typedef struct {
	bool established;

	bool src_nonce_ready;
	uint8_t src_nonce[ENCAP_NONCE_SIZE];
	uint32_t src_msg_count;
	bool dst_nonce_ready;
	uint8_t dst_nonce[ENCAP_NONCE_SIZE];
	uint32_t dst_msg_count;

	uint8_t preshared_key[ENCAP_KEY_SIZE];
	uint8_t session_key[ENCAP_KEY_SIZE];
	uint8_t session_nonce[ENCAP_NONCE_SIZE];
} encap_session_t;

typedef struct {
	void* msg_data;
	size_t msg_size;
} encap_msg_buf_t;

void encap_get_src_nonce(encap_session_t* state, uint8_t nonce[ENCAP_NONCE_SIZE]);
void encap_set_dst_nonce(encap_session_t* state, const uint8_t nonce[ENCAP_NONCE_SIZE]);

void encap_prepare(encap_session_t* state);
bool encap_establish(encap_session_t* state);

encap_result_t encap_message_encapsulate(encap_session_t* state, const void* msg_data, size_t msg_size, encap_msg_buf_t* out_msg);
encap_result_t encap_message_decapsulate(encap_session_t* state, const void* msg_data, size_t msg_size, encap_msg_buf_t* out_msg);

void encap_alloc(encap_msg_buf_t* buf, size_t size);
void encap_free(encap_msg_buf_t* buf);

#endif