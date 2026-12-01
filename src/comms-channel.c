#include "comms-channel.h"

#include <esp_log.h>

#if COMMS_CHANNEL_TYPE != COMMS_CHANNEL_IPV4
	#error "COMMS_CHANNEL_TYPE must be COMMS_CHANNEL_IPV4, the only transport implemented"
#endif

static msg_rx_cb_t s_msg_rx_cb;

// Single entry point for the transports: the protocol layer never sees a
// truncated, empty or oversized message.
static void channel_rx_dispatch(void* msg_data, size_t msg_size) {
	if (msg_data == NULL || msg_size == 0 || msg_size > COMMS_CHANNEL_MSG_MAX) {
		ESP_LOGW(LOG_TAG, "Dropping a malformed %u byte message", (unsigned)msg_size);
		return;
	}

	if (s_msg_rx_cb != NULL)
		s_msg_rx_cb(msg_data, msg_size);
}

bool comms_channel_init(void) {
	return comms_channel_ipv4_init();
}

void comms_channel_deinit(void) {
	s_msg_rx_cb = NULL;
	comms_channel_ipv4_deinit();
}

bool comms_channel_open(const char* addr, uint16_t port) {
	return comms_channel_ipv4_connect(addr, port);
}

void comms_channel_close(void) {
	comms_channel_ipv4_disconnect();
}

bool comms_channel_is_open(void) {
	return comms_channel_ipv4_is_open();
}

bool comms_channel_wait_open(TickType_t time) {
	return comms_channel_ipv4_wait_open(time);
}

void comms_channel_drop(void) {
	comms_channel_ipv4_drop();
}

bool comms_channel_session_id(uint8_t local_session_id[COMMS_CHANNEL_SESSION_SIZE], uint8_t peer_session_id[COMMS_CHANNEL_SESSION_SIZE]) {
	return comms_channel_ipv4_session_id(local_session_id, peer_session_id);
}

bool comms_channel_tx_msg(const void* msg_data, size_t msg_size) {
	return comms_channel_ipv4_tx_raw_msg(msg_data, msg_size);
}

bool comms_channel_rx_msg_cb(msg_rx_cb_t msg_rx_cb) {
	s_msg_rx_cb = msg_rx_cb;

	return comms_channel_ipv4_rx_raw_msg_cb(channel_rx_dispatch);
}
