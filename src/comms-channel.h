#ifndef _INC_ESP32_SCANNER_CHANNEL
#define _INC_ESP32_SCANNER_CHANNEL

#include "common.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "comms-encapsulation.h"
#include "comms-ip-tcp.h"
#include "stack-ip.h"

/*
 * Encrypted control channel over IPv4 or IPv6 TCP.
 *
 * The transport is chosen from host_addr when comms_open() is called.  The
 * channel owns the reconnect loop and drives the nonce/session handshake
 * through comms-encapsulation (encap_get_src_nonce, encap_set_dst_nonce,
 * encap_establish); callers only ever see plaintext application messages.
 *
 * comms_is_open() is true only after the TCP link is up AND the session has
 * been established.  The target is retried automatically until comms_close().
 */

#define COMMS_CHANNEL_MSG_MAX ENCAP_MSG_MAX_SIZE

typedef enum {
	COMMS_CHANNEL_TYPE_NONE = 0,
	COMMS_CHANNEL_TYPE_TCP_IPV4,
	COMMS_CHANNEL_TYPE_TCP_IPV6,
} comms_channel_type_t;

typedef struct {
	const char* host_addr;       // IPv4/IPv6 literal, copied by comms_open()
	uint16_t host_port;
	uint8_t key[ENCAP_KEY_SIZE]; // 32-byte pre-shared key
} comms_channel_config_t;

typedef void (*comms_msg_rx_cb_t)(const void* msg_data, size_t msg_size);

// Callback receives decrypted application messages in the transport task.
// The buffer is only valid for the duration of the call; NULL clears it.
void comms_msg_rx_cb(comms_msg_rx_cb_t message_rx_cb);

// Opens the link and starts the session; reconnects automatically until close.
// False on bad config or failure to start.
bool comms_open(const comms_channel_config_t* config);
void comms_close(void);
void comms_drop(void); // Forces a fresh reconnect/session

comms_channel_type_t comms_channel_type(void); // Detected/active transport
bool comms_is_open(void);                      // TCP connected AND session established
bool comms_wait_open(TickType_t ticks);

// Encrypts and sends one application message.
// False if not ready, oversized, or the write failed.
bool comms_msg_tx(const void* msg_data, size_t msg_size);

#endif
