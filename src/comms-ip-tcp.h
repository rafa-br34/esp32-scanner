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

typedef void (*ip_tcp_msg_rx_cb_t)(const void* msg_data, size_t msg_size);

typedef struct {
	uint32_t poll_time_ms;
	uint8_t* recv_buffer_data;
	uint8_t* recv_buffer_size;
	int address_family;
	bool conn_enable;
	int sock_handle;
	SemaphoreHandle_t sock_lock;
	ip_tcp_msg_rx_cb_t message_rx_cb;

	union {
		struct sockaddr_in v4;
		struct sockaddr_in6 v6;
	} dst_addr;
} conn_state_t;


void ip_tcp_init(conn_state_t* state);
void ip_tcp_deinit(conn_state_t* state);

bool ip_tcp_open(conn_state_t* state, int af_inet, const char* host_addr, uint16_t host_port);
void ip_tcp_close(conn_state_t* state);
void ip_tcp_drop(conn_state_t* state); // Drops to rebuild the link later on

bool ip_tcp_is_open(conn_state_t* state);
bool ip_tcp_wait_open(conn_state_t* state, TickType_t ticks);

void ip_tcp_msg_rx_cb(conn_state_t* state, ip_tcp_msg_rx_cb_t message_rx_cb);
bool ip_tcp_msg_tx(conn_state_t* state, const void* msg_data, size_t msg_size);

#endif