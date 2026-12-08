#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>

#include <esp_random.h>

#include "comms-encapsulation.h"


_Static_assert(sizeof(encap_msg_hdr_t) == ENCAP_FRAME_HDR_SIZE, "encap header size must match ENCAP_FRAME_HDR_SIZE");


static const uint8_t KDF_SESSION_NONCE_MARKER[28] = "esp32-scanner[session-nonce]";
static const uint8_t KDF_SESSION_KEY_MARKER[26] = "esp32-scanner[session-key]";


static bool encap_kdf(
	size_t hash_size,
	const uint8_t preshared_key[ENCAP_KEY_SIZE],
	const uint8_t* marker_data,
	size_t marker_size,
	const uint8_t nonce_initiator[ENCAP_NONCE_SIZE],
	const uint8_t nonce_responder[ENCAP_NONCE_SIZE],
	void* derived
) {
	blake2s_ctx_t hash_ctx;

	if (!blake2s_init(&hash_ctx, hash_size, preshared_key, ENCAP_KEY_SIZE))
		return false;

	blake2s_process(&hash_ctx, marker_data, marker_size);
	blake2s_process(&hash_ctx, nonce_initiator, ENCAP_NONCE_SIZE);
	blake2s_process(&hash_ctx, nonce_responder, ENCAP_NONCE_SIZE);

	blake2s_finalize(&hash_ctx, derived);

	return true;
}

static void encap_gen_nonce(const uint8_t session_nonce[16], uint32_t msg_index, uint8_t msg_dir, uint8_t nonce_out[24]) {
	// NOLINTBEGIN(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

	// `<u8[16] session_salt><u32 msg_index><u8 msg_dir><u8[3] zero>`
	memcpy(nonce_out, session_nonce, 16);  // session_salt
	memcpy(nonce_out + 16, &msg_index, 4); // msg_index
	nonce_out[20] = msg_dir;               // msg_dir
	memset(nonce_out + 21, 0, 3);          // zero

	// NOLINTEND(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
}

static CRYPTO_ALWAYS_INLINE void encap_nonce_copy(void* dst, const void* src) {
	memcpy(dst, src, ENCAP_NONCE_SIZE); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
}


void encap_alloc(encap_msg_buf_t* buf, size_t size) {
	// ESP-IDF's heap returns NULL for malloc(0), so an empty payload still needs a real allocation.
	buf->msg_data = malloc(size > 0 ? size : 1);
	buf->msg_size = buf->msg_data != NULL ? size : 0;
}
void encap_free(encap_msg_buf_t* buf) {
	free(buf->msg_data);
	buf->msg_data = NULL;
	buf->msg_size = 0;
}


void encap_prepare(encap_session_t* state) {
	state->established = false;

	state->src_nonce_ready = false;
	state->src_msg_count = 0;
	crypto_fastzero_sizeof(state->src_nonce);

	state->dst_nonce_ready = false;
	state->dst_msg_count = 0;
	crypto_fastzero_sizeof(state->dst_nonce);

	crypto_fastzero_sizeof(state->session_key);
	crypto_fastzero_sizeof(state->session_nonce);
}

void encap_get_src_nonce(encap_session_t* state, uint8_t nonce[ENCAP_NONCE_SIZE]) {
	state->src_nonce_ready = true;
	esp_fill_random(state->src_nonce, ENCAP_NONCE_SIZE);
	encap_nonce_copy(nonce, state->src_nonce);
}

void encap_set_dst_nonce(encap_session_t* state, const uint8_t nonce[ENCAP_NONCE_SIZE]) {
	state->dst_nonce_ready = true;
	encap_nonce_copy(state->dst_nonce, nonce);
}


bool encap_establish(encap_session_t* state) {
	if (!state->src_nonce_ready || !state->dst_nonce_ready)
		return false;

	// session_nonce = BLAKE2s(key = PSK, size = 16, data = "esp32-scanner[session-nonce]" || S_I || S_R)
	bool result_nonce = encap_kdf(
		16,
		state->preshared_key,
		KDF_SESSION_NONCE_MARKER,
		sizeof(KDF_SESSION_NONCE_MARKER),
		state->src_nonce,
		state->dst_nonce,
		state->session_nonce
	);
	if (!result_nonce)
		return false;

	// session_key = BLAKE2s(key = PSK, size = 16, data = "esp32-scanner[session-key]" || S_I || S_R)
	bool result_key = encap_kdf(
		32,
		state->preshared_key,
		KDF_SESSION_KEY_MARKER,
		sizeof(KDF_SESSION_KEY_MARKER),
		state->src_nonce,
		state->dst_nonce,
		state->session_key
	);
	if (!result_key)
		return false;

	return state->established = true;
};


encap_result_t encap_message_encapsulate(encap_session_t* state, const void* msg_data, size_t msg_size, encap_msg_buf_t* out_msg) {
	if (!state->established)
		return ENCAP_RES_RECONNECT; // Reconnect: Session not established
	if (msg_data == NULL || msg_size == 0 || out_msg == NULL || msg_size > ENCAP_MSG_MAX_SIZE)
		return ENCAP_RES_INVALID; // Invalid: Improper arguments
	if (state->src_msg_count >= ENCAP_MSG_MAX_COUNT)
		return ENCAP_RES_RECONNECT; // Reconnect: Reached the session's message limit

	uint8_t cipher_nonce[XCHACHA20_POLY1305_NONCE_SIZE];
	uint32_t msg_index = htonl(state->src_msg_count++);

	encap_gen_nonce(state->session_nonce, msg_index, ENCAP_DIR_SRC_TO_DST, cipher_nonce);

	encap_msg_hdr_t header;

	header.msg_size = htons(msg_size + sizeof(header));
	header.msg_index = msg_index;
	crypto_fastzero_sizeof(header.msg_reserved);

	encap_alloc(out_msg, msg_size + sizeof(header));
	if (out_msg->msg_data == NULL)
		return ENCAP_RES_RECONNECT; // Reconnect: Couldn't allocate for some reason

	bool result = xchacha20_poly1305_encrypt(
		state->session_key,
		cipher_nonce,
		&header,
		16,
		msg_data,
		msg_size,
		header.msg_tag,
		((uint8_t*)out_msg->msg_data) + sizeof(encap_msg_hdr_t)
	);

	if (!result) {
		encap_free(out_msg);
		return ENCAP_RES_RECONNECT; // Reconnect: Failed to encrypt
	}

	// NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memcpy(out_msg->msg_data, &header, sizeof(header));

	return ENCAP_RES_OKAY;
}
encap_result_t encap_message_decapsulate(encap_session_t* state, const void* msg_data, size_t msg_size, encap_msg_buf_t* out_msg) {
	if (!state->established)
		return ENCAP_RES_RECONNECT; // Reconnect: Session not established
	if (msg_data == NULL || msg_size < ENCAP_FRAME_HDR_SIZE || out_msg == NULL || msg_size > ENCAP_FRAME_MAX_SIZE)
		return ENCAP_RES_INVALID; // Invalid: Improper arguments
	if (state->dst_msg_count >= ENCAP_MSG_MAX_COUNT)
		return ENCAP_RES_RECONNECT; // Reconnect: Receiver reached its maximum message limit.

	encap_msg_hdr_t* header = (encap_msg_hdr_t*)msg_data;

	uint32_t hdr_msg_size = ntohs(header->msg_size);
	uint32_t hdr_msg_index = ntohl(header->msg_index);
	size_t msg_payload_size = msg_size - sizeof(encap_msg_hdr_t);

	if (hdr_msg_size != msg_size)
		return ENCAP_RES_RECONNECT; // Reconnect: Possible desync, header msg_size doesn't match msg_size

	if (hdr_msg_index != state->dst_msg_count)
		return ENCAP_RES_RECONNECT; // Reconnect: Possible desync, unexpected hdr_msg_index

	uint8_t cipher_nonce[XCHACHA20_POLY1305_NONCE_SIZE];
	encap_gen_nonce(state->session_nonce, header->msg_index, ENCAP_DIR_DST_TO_SRC, cipher_nonce);

	encap_alloc(out_msg, msg_payload_size);
	if (out_msg->msg_data == NULL)
		return ENCAP_RES_RECONNECT; // Reconnect: Couldn't allocate for some reason

	bool result = xchacha20_poly1305_decrypt(
		state->session_key,
		cipher_nonce,
		header,
		16,
		header + 1,
		msg_payload_size,
		header->msg_tag,
		out_msg->msg_data
	);

	if (!result) {
		encap_free(out_msg);
		return ENCAP_RES_RECONNECT; // Reconnect: Failed to decrypt
	}

	state->dst_msg_count++;

	return ENCAP_RES_OKAY;
}
