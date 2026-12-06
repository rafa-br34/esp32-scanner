#ifndef _INC_ESP32_SCANNER_CHANNEL
#define _INC_ESP32_SCANNER_CHANNEL

#include "common.h"

#include "stack-ip.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

// Channel types
#define COMMS_CHANNEL_IPV4 1

#define COMMS_CHANNEL_FRAME_MAX      4096
#define COMMS_CHANNEL_FRAME_PREAMBLE 2
#define COMMS_CHANNEL_MSG_MAX        (COMMS_CHANNEL_FRAME_MAX - COMMS_CHANNEL_FRAME_PREAMBLE)
#define COMMS_CHANNEL_SESSION_SIZE   16

typedef void (*msg_rx_cb_t)(const void* msg_data, size_t msg_size);

void comms_channel_tx_msg(const void* msg_data, size_t msg_size);
void comms_channel_rx_msg_cb(msg_rx_cb_t msg_rx_cb);
bool comms_channel_wait_open(TickType_t time);


//
//
// IPv4
#if COMMS_CHANNEL_IPV4 == 1

bool comms_channel_ipv4_init(void);
void comms_channel_ipv4_deinit(void);

bool comms_channel_ipv4_connect(const char* addr, uint16_t port);
void comms_channel_ipv4_disconnect(void);
void comms_channel_ipv4_drop(void);

bool comms_channel_ipv4_is_open(void);
bool comms_channel_ipv4_wait_open(TickType_t time);

void comms_channel_ipv4_tx_raw_msg(const void* msg_data, size_t msg_size);
void comms_channel_ipv4_rx_raw_msg_cb(msg_rx_cb_t msg_rx_cb);

#endif

#endif