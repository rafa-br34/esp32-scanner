#include "comms-ip-tcp.h"

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <netdb.h>

#include <esp_log.h>
#include <esp_netif.h>
#include <esp_random.h>
#include <esp_timer.h>

#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/semphr.h>
#include <freertos/task.h>


// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static bool parse_inet_addr(const char* addr, uint16_t port, int af_type, void* dst_sockaddr) {
	void* dst_addr;

	if (af_type == AF_INET) {
		struct sockaddr_in* saddr = (struct sockaddr_in*)dst_sockaddr;
		saddr->sin_family = af_type;
		saddr->sin_port = htons(port);
		dst_addr = &saddr->sin_addr;
	}
	else if (af_type == AF_INET6) {
		struct sockaddr_in6* saddr = (struct sockaddr_in6*)dst_sockaddr;
		saddr->sin6_family = af_type;
		saddr->sin6_port = htons(port);
		dst_addr = &saddr->sin6_addr;
	}
	else {
		ESP_LOGE(LOG_TAG, "Incorrect address family type %d", af_type);
		return false;
	}

	int err = inet_pton(af_type, addr, dst_addr);
	if (err <= 0) {
		ESP_LOGE(LOG_TAG, "Failed to parse address \"%s\" errno: %d", addr, errno);
		return false;
	}

	return true;
}

static uint32_t ip_tcp_now_ms(void) {
	return (uint32_t)(esp_timer_get_time() / 1000);
}

static bool ip_tcp_deadline_passed(uint32_t deadline) {
	return (int32_t)(deadline - ip_tcp_now_ms()) <= 0;
}

static bool ip_tcp_socket_create(conn_state_t* state) {
	state->sock_handle = socket(state->address_family, SOCK_STREAM, IPPROTO_IP);

	if (state->sock_handle < 0) {
		ESP_LOGE(LOG_TAG, "Unable to create socket: errno %d", errno);
		return false;
	}

	return true;
}

static void ip_tcp_socket_cleanup(conn_state_t* state) {
	if (state->sock_handle != -1) {
		ESP_LOGE(LOG_TAG, "Shutting down socket");
		shutdown(state->sock_handle, 0);
		close(state->sock_handle);
		state->sock_handle = -1;
	}
}

static int ip_tcp_socket_wait(conn_state_t* state, bool for_write, uint32_t timeout_ms) {
	fd_set set;
	struct timeval timeout;

	FD_ZERO(&set);
	FD_SET(state->sock_handle, &set);

	timeout.tv_sec = (time_t)(timeout_ms / 1000);
	timeout.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);

	const int err = select(
		state->sock_handle + 1,
		for_write ? NULL : &set,
		for_write ? &set : NULL,
		NULL,
		&timeout
	);

	if (err > 0)
		return 1;
	if (err == 0)
		return 0;

	if (errno == EINTR)
		return 1;

	return -1;
}

static void ip_tcp_socket_write(conn_state_t* state, void* msg_data, size_t msg_size, uint32_t timeout_ms) {
	int result;

	while (msg_size > 0) {

		result = send(state->sock_handle, payload, strlen(payload), 0);
		if (result < 0) {
			ESP_LOGE(LOG_TAG, "Error occurred during sending: errno %d", errno);
			break;
		}
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static void socket_v4_conn_task() {
	while (s_v4_conn_enable) {
		if (!v4_socket_create()) {
			vTaskDelay(pdMS_TO_TICKS(1000));
			continue;
		}
		ESP_LOGI(
			LOG_TAG,
			"Socket created, connecting to " IPV4FMT_STR ":%d",
			IPV4FMT_U32(s_v4_dst_addr.sin_addr.s_addr),
			s_v4_dst_addr.sin_port
		);

		int err = connect(s_v4_handle_sock, (struct sockaddr*)&s_v4_dst_addr, sizeof(s_v4_dst_addr));
		if (err != 0) {
			ESP_LOGE(LOG_TAG, "Socket unable to connect: errno %d", errno);
			goto _sock_restart;
		}
		ESP_LOGI(LOG_TAG, "Successfully connected");

		v4_socket_conn_loop();

	_sock_restart:
		v4_socket_cleanup();
	}

	v4_socket_cleanup();
	vTaskDelete(NULL);
}

bool comms_channel_ipv4_connect(const char* addr, uint16_t port) {
	if (!parse_inet_addr(addr, port, AF_INET, &s_v4_dst_addr)) {
		ESP_LOGE(LOG_TAG, "Failed to parse address, won't continue connection attempt");
		return false;
	}
}