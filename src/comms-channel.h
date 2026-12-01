#ifndef _INC_ESP32_SCANNER_CHANNEL
#define _INC_ESP32_SCANNER_CHANNEL

#include "common.h"

#include "stack-ip.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#define COMMS_CHANNEL_IPV4 1

typedef void (*msg_rx_cb_t)(const void* msg_data, size_t msg_size);

void comms_channel_tx_msg(const void* msg_data, size_t msg_size);
void comms_channel_rx_msg_cb(msg_rx_cb_t msg_rx_cb);
bool comms_channel_wait_open(TickType_t time);

#if COMMS_CHANNEL_IPV4 == 1
bool comms_channel_ipv4_connect(const char* addr, uint16_t port);
void comms_channel_ipv4_tx_raw_msg(const void* msg_data, size_t msg_size);
void comms_channel_ipv4_rx_raw_msg_cb(msg_rx_cb_t msg_rx_cb);
#endif

#endif