#ifndef _INC_ESP32_SCANNER_CHANNEL
#define _INC_ESP32_SCANNER_CHANNEL

#include "common.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

/*
 * Control channel: the transport under the protobuf control protocol.
 *
 * A channel is an ordered stream of opaque messages. Framing is its only job:
 *
 *     <u16 frame_size><u8 frame_data[frame_size - 2]>
 *
 * frame_size is big-endian and counts the whole frame, so it is always between
 * COMMS_CHANNEL_FRAME_PREAMBLE and COMMS_CHANNEL_FRAME_MAX. The protocol layer
 * puts its <u32 nonce> at the start of frame_data.
 *
 * One transport is compiled in at a time (COMMS_CHANNEL_TYPE). It owns its
 * task, reconnects on its own and reports the link through
 * comms_channel_is_open()/comms_channel_wait_open(). Every link comes up with
 * fresh random session salts, one per side, which the protocol mixes into its
 * nonces so they never repeat across reconnects or reboots.
 *
 * The rx callback runs in the transport task: it owns the buffer only for the
 * duration of the call and must not block.
 */

#define COMMS_CHANNEL_IPV4 1

#ifndef COMMS_CHANNEL_TYPE
	#define COMMS_CHANNEL_TYPE COMMS_CHANNEL_IPV4
#endif

#define COMMS_CHANNEL_FRAME_MAX      4096
#define COMMS_CHANNEL_FRAME_PREAMBLE 2
#define COMMS_CHANNEL_MSG_MAX        (COMMS_CHANNEL_FRAME_MAX - COMMS_CHANNEL_FRAME_PREAMBLE)
#define COMMS_CHANNEL_SESSION_SIZE   16

typedef void (*msg_rx_cb_t)(void* msg_data, size_t msg_size);

bool comms_channel_init(void);
void comms_channel_deinit(void);

// Starts (or retargets) the connection; reconnection is the transport's job.
bool comms_channel_open(const char* addr, uint16_t port);
void comms_channel_close(void);

bool comms_channel_is_open(void);
bool comms_channel_wait_open(TickType_t time);

// Drops the link so the transport rebuilds it, e.g. after a frame that could
// not be decrypted or arrived out of order. Safe from the rx callback.
void comms_channel_drop(void);

// Session salts of the current link: the one this side sends under and the one
// the peer sends under. False while the link is down.
bool comms_channel_session_id(uint8_t local_session_id[COMMS_CHANNEL_SESSION_SIZE], uint8_t peer_session_id[COMMS_CHANNEL_SESSION_SIZE]);

// Sends one message. False when the link is down, the message does not fit in
// a frame, or the write timed out.
bool comms_channel_tx_msg(const void* msg_data, size_t msg_size);

// Sets (or clears, with NULL) the receiver of whole messages.
bool comms_channel_rx_msg_cb(msg_rx_cb_t msg_rx_cb);


#if COMMS_CHANNEL_TYPE == COMMS_CHANNEL_IPV4
/*
 * TCP transport.
 *
 * The board is the client: it connects to addr:port, retries with an
 * exponential backoff, and drops the socket as soon as a read or a write fails
 * so a half-dead link is never mistaken for a working one.
 *
 * Session: right after the TCP handshake each side writes
 * COMMS_CHANNEL_SESSION_SIZE random bytes in the clear, before the first frame.
 * The client writes its own salt first and then reads the host's.
 */
bool comms_channel_ipv4_init(void);
void comms_channel_ipv4_deinit(void);

bool comms_channel_ipv4_connect(const char* addr, uint16_t port);
void comms_channel_ipv4_disconnect(void);
void comms_channel_ipv4_drop(void);

bool comms_channel_ipv4_is_open(void);
bool comms_channel_ipv4_wait_open(TickType_t time);
bool comms_channel_ipv4_session_id(uint8_t local_session_id[COMMS_CHANNEL_SESSION_SIZE], uint8_t peer_session_id[COMMS_CHANNEL_SESSION_SIZE]);

bool comms_channel_ipv4_tx_raw_msg(const void* msg_data, size_t msg_size);
bool comms_channel_ipv4_rx_raw_msg_cb(msg_rx_cb_t msg_rx_cb);
#endif

#endif
