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

// Channel types
#define COMMS_CHANNEL_IPV4 1

typedef void (*msg_rx_cb_t)(const void* msg_data, size_t msg_size);

bool comms_open();
void comms_close();
void comms_drop();

bool comms_is_open();
bool comms_wait_open(TickType_t ticks);

void comms_msg_rx_cb(msg_rx_cb_t message_rx_cb);
bool comms_msg_tx(const void* msg_data, size_t msg_size);

#endif