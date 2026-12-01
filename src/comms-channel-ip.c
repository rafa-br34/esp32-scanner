#include "comms-channel.h"

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <netdb.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <esp_netif.h>
#include <esp_log.h>


static bool s_v4_conn_enable;
static int s_v4_handle_sock;
static struct sockaddr_in s_v4_dst_addr;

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

static bool v4_socket_create() {
	s_v4_handle_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
	if (s_v4_handle_sock < 0) {
		ESP_LOGE(LOG_TAG, "Unable to create socket: errno %d", errno);
		return false;
	}

	return true;
}

static void v4_socket_cleanup() {
	if (s_v4_handle_sock != -1) {
		ESP_LOGE(LOG_TAG, "Shutting down socket");
		shutdown(s_v4_handle_sock, 0);
		close(s_v4_handle_sock);
		s_v4_handle_sock = -1;
	}
}

static void v4_socket_conn_loop() {
	int result;
	uint8_t rx_buffer[128];

	while (s_v4_conn_enable) {
		result = send(s_v4_handle_sock, payload, strlen(payload), 0);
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
