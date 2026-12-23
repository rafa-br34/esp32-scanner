#ifndef _INC_ESP32_SCANNER_IP_TCP
#define _INC_ESP32_SCANNER_IP_TCP
#include "common.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <sys/socket.h>
#include <arpa/inet.h>

#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

#include "stack-ip.h"

// A frame is one complete message and carries its own size in its first two bytes: <u16 msg_size><u8 msg_data[]>
// The size is network-order and counts the field itself, so the receive callback gets the whole frame back and can
// hand it straight to the encapsulation layer.
#define IP_TCP_FRAME_SIZE_FIELD 2
#define IP_TCP_MSG_MAX          UINT16_MAX
#define IP_TCP_MSG_MIN          (IP_TCP_FRAME_SIZE_FIELD + 1)

// Longest the receive path sleeps between socket state checks, so it also bounds how long close/drop take to land.
#define IP_TCP_POLL_DEFAULT_MS 100

typedef void (*ip_tcp_msg_rx_cb_t)(const void* msg_data, size_t msg_size);

typedef struct conn_state conn_state_t;
typedef bool (*ip_tcp_handshake_cb_t)(conn_state_t* state);

/*
 * One client TCP link.
 *
 * The caller owns the whole struct and the receive buffer: zero it, ip_tcp_init(), point recv_buffer_data at a
 * buffer of recv_buffer_size bytes, then ip_tcp_open(). The transport task keeps rebuilding the link until
 * ip_tcp_close(), so losing the host only delays the next session instead of ending it. The fields above the
 * transport ones are caller tuned, anything below belongs to the transport and must not be touched while it runs.
 */
struct conn_state {
	uint32_t poll_time_ms;
	uint8_t* recv_buffer_data; // One complete frame, size field included
	size_t recv_buffer_size;
	ip_tcp_msg_rx_cb_t message_rx_cb;
	ip_tcp_handshake_cb_t handshake_cb; // Optional, runs right after every TCP connect

	int address_family;
	int sock_handle;
	SemaphoreHandle_t sock_lock;
	EventGroupHandle_t conn_events;
	TaskHandle_t conn_task;
	volatile bool conn_enable;
	volatile bool drop_requested;

	union {
		struct sockaddr_in v4;
		struct sockaddr_in6 v6;
	} dst_addr;
};


void ip_tcp_init(conn_state_t* state);
void ip_tcp_deinit(conn_state_t* state);

// Parses the address and starts the connection task, which reconnects until ip_tcp_close().
// Returns false on a bad address, a missing receive buffer or a transport that is not initialised.
bool ip_tcp_open(conn_state_t* state, int address_family, const char* host_addr, uint16_t host_port);
void ip_tcp_close(conn_state_t* state);
void ip_tcp_drop(conn_state_t* state); // Drops to rebuild the link later on

bool ip_tcp_is_open(conn_state_t* state);
bool ip_tcp_wait_open(conn_state_t* state, TickType_t ticks);

// The callback runs in the transport task, never with the socket lock held, and the message buffer is only valid
// for the duration of the call. The whole frame is delivered, size field included, and a frame that does not fit
// recv_buffer_size tears the link down instead of being split. NULL disables delivery.
void ip_tcp_msg_rx_cb(conn_state_t* state, ip_tcp_msg_rx_cb_t message_rx_cb);

// Optional per-link handshake. It runs in the transport task after the TCP connection is published and before
// the framed receive loop starts; returning false tears the link down and retries it. While it runs, use only
// the raw helpers below (they do not use the frame size field or the socket lock).
void ip_tcp_handshake_cb(conn_state_t* state, ip_tcp_handshake_cb_t handshake_cb);
bool ip_tcp_handshake_tx(conn_state_t* state, const void* data, size_t size);
bool ip_tcp_handshake_rx(conn_state_t* state, void* data, size_t size, uint32_t timeout_ms);

// Sends one complete frame, taking its size from the frame's own size field. False when the link is down, the
// frame is malformed or the write did not finish; a half written frame drops the link so the next session starts
// from a clean stream.
bool ip_tcp_msg_tx(conn_state_t* state, const void* msg_data, size_t msg_size);

#endif
