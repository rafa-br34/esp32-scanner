#include "comms-channel.h"

#include "stack-ip.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <esp_log.h>
#include <esp_random.h>
#include <esp_timer.h>

#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

/*
 * TCP transport for the control channel.
 *
 * The board is the client. One task owns the socket: it connects with a
 * deadline, writes the session salt, serves frames until the link breaks and
 * then reconnects with an exponential backoff. Every read and write is
 * bounded, so a host that stops draining the socket can never wedge the
 * scanner, and a frame that fails halfway replaces the connection instead of
 * leaving the stream desynchronised.
 */

#define COMMS_IPV4_TASK_STACK 4096
#define COMMS_IPV4_TASK_PRIO  3 // Below both scan workers, this is control plane

#define COMMS_IPV4_CONNECT_TIMEOUT_MS 10000
#define COMMS_IPV4_IO_TIMEOUT_MS      2000
#define COMMS_IPV4_SESSION_TIMEOUT_MS 5000
#define COMMS_IPV4_POLL_TIME_MS       100
#define COMMS_IPV4_STOP_TIMEOUT_MS    5000
#define COMMS_IPV4_BACKOFF_MIN_MS     500
#define COMMS_IPV4_BACKOFF_MAX_MS     15000

#define COMMS_IPV4_HOST_MAX 64
#define COMMS_IPV4_LINK_BIT (_SCN_BIT(0))


static char s_host[COMMS_IPV4_HOST_MAX];
static uint16_t s_port;

static EventGroupHandle_t s_link_event_group;
static SemaphoreHandle_t s_sock_lock;
static msg_rx_cb_t s_msg_rx_cb;

static volatile bool s_task_enable;
static volatile bool s_task_alive;
static volatile bool s_is_open;
static int s_sock = -1;

static uint8_t s_session_local[COMMS_CHANNEL_SESSION_SIZE];
static uint8_t s_session_peer[COMMS_CHANNEL_SESSION_SIZE];

// Owned by the link task
static uint8_t s_rx_frame[COMMS_CHANNEL_FRAME_MAX];


static uint32_t comms_ipv4_now_ms(void) {
	return (uint32_t)(esp_timer_get_time() / 1000);
}

static bool comms_ipv4_deadline_passed(uint32_t deadline) {
	return (int32_t)(deadline - comms_ipv4_now_ms()) <= 0;
}

static void comms_ipv4_set_open(bool is_open) {
	s_is_open = is_open;

	if (is_open)
		xEventGroupSetBits(s_link_event_group, COMMS_IPV4_LINK_BIT);
	else
		xEventGroupClearBits(s_link_event_group, COMMS_IPV4_LINK_BIT);
}


/*
 * Socket helpers
 */

// 1 = ready, 0 = timed out, -1 = the socket is gone
static int comms_ipv4_wait(int sock, bool for_write, uint32_t timeout_ms) {
	fd_set set;
	struct timeval timeout;

	FD_ZERO(&set);
	FD_SET(sock, &set);

	timeout.tv_sec = (time_t)(timeout_ms / 1000);
	timeout.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);

	const int err = select(sock + 1, for_write ? NULL : &set, for_write ? &set : NULL, NULL, &timeout);

	if (err > 0)
		return 1;
	if (err == 0)
		return 0;
	if (errno == EINTR)
		return 1;

	return -1;
}

// Reads exactly `size` bytes within the deadline. A frame read aborts as soon as
// the link is dropped; the salt exchange happens before the link is up, so it
// opts out of that check.
static bool comms_ipv4_read(int sock, void* data, size_t size, uint32_t timeout_ms, bool stop_on_link_down) {
	uint8_t* dst = data;
	const uint32_t deadline = comms_ipv4_now_ms() + timeout_ms;

	while (size > 0) {
		if (!s_task_enable || (stop_on_link_down && !s_is_open))
			return false;

		const int ready = comms_ipv4_wait(sock, false, COMMS_IPV4_POLL_TIME_MS);

		if (ready < 0)
			return false;
		if (ready == 0) {
			if (comms_ipv4_deadline_passed(deadline))
				return false;
			continue;
		}

		const ssize_t received = recv(sock, dst, size, 0);

		if (received == 0) // The peer closed its side
			return false;
		if (received < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
				continue;
			return false;
		}

		dst += received;
		size -= (size_t)received;
	}

	return true;
}

static bool comms_ipv4_write(int sock, const void* data, size_t size, uint32_t timeout_ms) {
	const uint8_t* src = data;
	const uint32_t deadline = comms_ipv4_now_ms() + timeout_ms;

	while (size > 0) {
		const int ready = comms_ipv4_wait(sock, true, COMMS_IPV4_POLL_TIME_MS);

		if (ready < 0)
			return false;
		if (ready == 0) {
			if (comms_ipv4_deadline_passed(deadline))
				return false;
			continue;
		}

		const ssize_t sent = send(sock, src, size, 0);

		if (sent < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
				continue;
			return false;
		}

		src += sent;
		size -= (size_t)sent;
	}

	return true;
}

// Closes the current socket and clears the link. Only the link task closes.
static void comms_ipv4_socket_close(void) {
	comms_ipv4_set_open(false);

	int sock = -1;

	if (s_sock_lock != NULL && xSemaphoreTake(s_sock_lock, portMAX_DELAY) == pdTRUE) {
		sock = s_sock;
		s_sock = -1;
		xSemaphoreGive(s_sock_lock);
	}

	if (sock >= 0) {
		shutdown(sock, 0);
		close(sock);
	}
}

// Non-blocking connect with a deadline. Returns the socket, or -1 on failure.
static int comms_ipv4_socket_open(void) {
	char host[COMMS_IPV4_HOST_MAX];
	struct sockaddr_in dst_addr;
	uint16_t port;

	if (xSemaphoreTake(s_sock_lock, portMAX_DELAY) != pdTRUE)
		return -1;

	memcpy(host, s_host, sizeof(host));
	port = s_port;

	xSemaphoreGive(s_sock_lock);

	memset(&dst_addr, 0, sizeof(dst_addr));
	dst_addr.sin_family = AF_INET;
	dst_addr.sin_port = htons(port);

	if (inet_pton(AF_INET, host, &dst_addr.sin_addr) != 1) {
		ESP_LOGE(LOG_TAG, "Invalid IPv4 address \"%s\"", host);
		return -1;
	}

	const int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

	if (sock < 0) {
		ESP_LOGE(LOG_TAG, "Unable to create socket, errno %d", errno);
		return -1;
	}

	// Non-blocking from the start, so connect() is bounded by our own deadline
	// instead of the stack's much longer one
	const int flags = fcntl(sock, F_GETFL, 0);

	if (flags >= 0)
		fcntl(sock, F_SETFL, flags | O_NONBLOCK);

	int enable = 1;

	if (setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &enable, sizeof(enable)) != 0)
		ESP_LOGW(LOG_TAG, "Unable to disable Nagle, errno %d", errno);

	if (setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &enable, sizeof(enable)) != 0)
		ESP_LOGW(LOG_TAG, "Unable to enable keepalive, errno %d", errno);

	const int connect_err = connect(sock, (struct sockaddr*)&dst_addr, sizeof(dst_addr));

	if (connect_err != 0 && errno != EINPROGRESS) {
		ESP_LOGW(LOG_TAG, "Unable to connect to " IPV4FMT_STR ":%u, errno %d", IPV4FMT_U32(ntohl(dst_addr.sin_addr.s_addr)), (unsigned)port, errno);
		close(sock);
		return -1;
	}

	if (connect_err != 0) {
		const uint32_t deadline = comms_ipv4_now_ms() + COMMS_IPV4_CONNECT_TIMEOUT_MS;
		bool is_connected = false;

		// Polled so a disconnect request is noticed while the connect is pending
		while (s_task_enable) {
			const int ready = comms_ipv4_wait(sock, true, COMMS_IPV4_POLL_TIME_MS);

			if (ready < 0)
				break;
			if (ready == 1) {
				is_connected = true;
				break;
			}
			if (comms_ipv4_deadline_passed(deadline))
				break;
		}

		int sock_error = 0;
		socklen_t sock_error_len = sizeof(sock_error);

		if (!is_connected || getsockopt(sock, SOL_SOCKET, SO_ERROR, &sock_error, &sock_error_len) != 0 || sock_error != 0) {
			ESP_LOGW(LOG_TAG, "Unable to connect to " IPV4FMT_STR ":%u, errno %d", IPV4FMT_U32(ntohl(dst_addr.sin_addr.s_addr)), (unsigned)port, sock_error);
			close(sock);
			return -1;
		}
	}

	if (xSemaphoreTake(s_sock_lock, portMAX_DELAY) != pdTRUE) {
		close(sock);
		return -1;
	}

	if (!s_task_enable) { // disconnect() raced us
		xSemaphoreGive(s_sock_lock);
		close(sock);
		return -1;
	}

	s_sock = sock;
	xSemaphoreGive(s_sock_lock);

	ESP_LOGI(LOG_TAG, "Connected to " IPV4FMT_STR ":%u", IPV4FMT_U32(ntohl(dst_addr.sin_addr.s_addr)), (unsigned)port);

	return sock;
}


/*
 * Link task
 */

static bool comms_ipv4_session_start(int sock) {
	esp_fill_random(s_session_local, sizeof(s_session_local));

	// Each side salts the frames it sends, so a replayed salt can break a
	// session but can never make a sender repeat a nonce. Own salt, then peer's.
	if (!comms_ipv4_write(sock, s_session_local, sizeof(s_session_local), COMMS_IPV4_IO_TIMEOUT_MS))
		return false;

	return comms_ipv4_read(sock, s_session_peer, sizeof(s_session_peer), COMMS_IPV4_SESSION_TIMEOUT_MS, false);
}

static void comms_ipv4_task_rx(int sock) {
	uint8_t preamble[COMMS_CHANNEL_FRAME_PREAMBLE];

	while (s_task_enable && s_is_open) {
		const int ready = comms_ipv4_wait(sock, false, COMMS_IPV4_POLL_TIME_MS);

		if (ready < 0) {
			ESP_LOGW(LOG_TAG, "select() failed, errno %d", errno);
			break;
		}

		if (ready == 0)
			continue;

		if (!comms_ipv4_read(sock, preamble, sizeof(preamble), COMMS_IPV4_IO_TIMEOUT_MS, true)) {
			ESP_LOGW(LOG_TAG, "Unable to read a frame preamble, errno %d", errno);
			break;
		}

		const size_t frame_size = ((size_t)preamble[0] << 8) | preamble[1];

		if (frame_size <= COMMS_CHANNEL_FRAME_PREAMBLE || frame_size > COMMS_CHANNEL_FRAME_MAX) {
			ESP_LOGE(LOG_TAG, "Peer announced an out of bounds frame (%u bytes)", (unsigned)frame_size);
			break;
		}

		const size_t msg_size = frame_size - COMMS_CHANNEL_FRAME_PREAMBLE;

		if (!comms_ipv4_read(sock, s_rx_frame, msg_size, COMMS_IPV4_IO_TIMEOUT_MS, true)) {
			ESP_LOGW(LOG_TAG, "Unable to read a %u byte frame, errno %d", (unsigned)frame_size, errno);
			break;
		}

		if (s_msg_rx_cb != NULL)
			s_msg_rx_cb(s_rx_frame, msg_size);
	}
}

static void comms_ipv4_task(void* task_param) {
	_SCN_UNUSED(task_param);

	size_t backoff_ms = COMMS_IPV4_BACKOFF_MIN_MS;

	ESP_LOGI(LOG_TAG, "Link task started");

	while (s_task_enable) {
		const int sock = comms_ipv4_socket_open();

		if (sock < 0) {
			ESP_LOGW(LOG_TAG, "Connection attempt failed, retrying in %u ms", (unsigned)backoff_ms);
			vTaskDelay(pdMS_TO_TICKS(backoff_ms));

			backoff_ms = backoff_ms * 2 > COMMS_IPV4_BACKOFF_MAX_MS ? COMMS_IPV4_BACKOFF_MAX_MS : backoff_ms * 2;
			continue;
		}

		if (!comms_ipv4_session_start(sock)) {
			ESP_LOGW(LOG_TAG, "Unable to start a session, errno %d", errno);
			comms_ipv4_socket_close();
			vTaskDelay(pdMS_TO_TICKS(backoff_ms));
			continue;
		}

		backoff_ms = COMMS_IPV4_BACKOFF_MIN_MS;
		comms_ipv4_set_open(true);

		ESP_LOGI(LOG_TAG, "Link is up");
		comms_ipv4_task_rx(sock);

		comms_ipv4_socket_close();

		if (s_task_enable)
			ESP_LOGW(LOG_TAG, "Link lost, reconnecting");
	}

	comms_ipv4_socket_close();

	s_task_alive = false;
	ESP_LOGI(LOG_TAG, "Link task stopped");
	vTaskDelete(NULL);
}

static bool comms_ipv4_task_wait_stop(uint32_t timeout_ms) {
	const uint32_t deadline = comms_ipv4_now_ms() + timeout_ms;

	while (s_task_alive) {
		if (comms_ipv4_deadline_passed(deadline))
			return false;
		vTaskDelay(pdMS_TO_TICKS(10));
	}

	return true;
}


/*
 * Public API
 */

bool comms_channel_ipv4_init(void) {
	if (s_sock_lock == NULL)
		s_sock_lock = xSemaphoreCreateMutex();

	if (s_sock_lock == NULL) {
		ESP_LOGE(LOG_TAG, "No memory for the socket lock");
		return false;
	}

	if (s_link_event_group == NULL)
		s_link_event_group = xEventGroupCreate();

	if (s_link_event_group == NULL) {
		ESP_LOGE(LOG_TAG, "No memory for the link event group");
		return false;
	}

	return true;
}

void comms_channel_ipv4_deinit(void) {
	comms_channel_ipv4_disconnect();

	if (s_link_event_group != NULL) {
		vEventGroupDelete(s_link_event_group);
		s_link_event_group = NULL;
	}

	if (s_sock_lock != NULL) {
		vSemaphoreDelete(s_sock_lock);
		s_sock_lock = NULL;
	}
}

bool comms_channel_ipv4_connect(const char* addr, uint16_t port) {
	struct in_addr parsed_addr;

	if (s_sock_lock == NULL || s_link_event_group == NULL) {
		ESP_LOGE(LOG_TAG, "comms_channel_ipv4_connect() before comms_channel_ipv4_init()");
		return false;
	}

	if (addr == NULL || addr[0] == '\0' || port == 0) {
		ESP_LOGE(LOG_TAG, "Invalid control host \"%s\":%u", addr != NULL ? addr : "(null)", (unsigned)port);
		return false;
	}

	if (strlen(addr) >= COMMS_IPV4_HOST_MAX) {
		ESP_LOGE(LOG_TAG, "Control host \"%s\" does not fit in %u bytes", addr, (unsigned)COMMS_IPV4_HOST_MAX);
		return false;
	}

	if (inet_pton(AF_INET, addr, &parsed_addr) != 1) {
		ESP_LOGE(LOG_TAG, "Control host \"%s\" is not an IPv4 address", addr);
		return false;
	}

	// Retargeting a running link is a stop-then-start, never two link tasks
	if (s_task_alive) {
		s_task_enable = false;

		if (!comms_ipv4_task_wait_stop(COMMS_IPV4_STOP_TIMEOUT_MS)) {
			ESP_LOGE(LOG_TAG, "Previous link task is still running, refusing to reconnect");
			return false;
		}
	}

	if (xSemaphoreTake(s_sock_lock, portMAX_DELAY) != pdTRUE)
		return false;

	memcpy(s_host, addr, strlen(addr) + 1); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	s_port = port;
	s_task_enable = true;

	xSemaphoreGive(s_sock_lock);

	s_task_alive = true;

	if (xTaskCreate(comms_ipv4_task, "comms_ipv4_link", COMMS_IPV4_TASK_STACK, NULL, COMMS_IPV4_TASK_PRIO, NULL) != pdPASS) {
		ESP_LOGE(LOG_TAG, "No memory for the link task");
		s_task_enable = false;
		s_task_alive = false;
		return false;
	}

	return true;
}

void comms_channel_ipv4_disconnect(void) {
	s_task_enable = false;
	comms_ipv4_set_open(false);

	if (s_task_alive && !comms_ipv4_task_wait_stop(COMMS_IPV4_STOP_TIMEOUT_MS))
		ESP_LOGW(LOG_TAG, "Link task did not stop within %u ms", (unsigned)COMMS_IPV4_STOP_TIMEOUT_MS);

	comms_ipv4_socket_close();
}

void comms_channel_ipv4_drop(void) {
	// Clearing the link flag is enough: the receive loop exits and the link
	// task rebuilds the connection on its own.
	comms_ipv4_set_open(false);
}

bool comms_channel_ipv4_is_open(void) {
	return s_is_open;
}

bool comms_channel_ipv4_wait_open(TickType_t time) {
	if (s_link_event_group == NULL)
		return false;

	if (s_is_open)
		return true;

	const EventBits_t bits = xEventGroupWaitBits(s_link_event_group, COMMS_IPV4_LINK_BIT, pdFALSE, pdTRUE, time);

	return (bits & COMMS_IPV4_LINK_BIT) != 0;
}

bool comms_channel_ipv4_session_id(uint8_t local_session_id[COMMS_CHANNEL_SESSION_SIZE], uint8_t peer_session_id[COMMS_CHANNEL_SESSION_SIZE]) {
	if (local_session_id == NULL || peer_session_id == NULL || !s_is_open)
		return false;

	memcpy(local_session_id, s_session_local, sizeof(s_session_local)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memcpy(peer_session_id, s_session_peer, sizeof(s_session_peer));    // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

	return true;
}

bool comms_channel_ipv4_tx_raw_msg(const void* msg_data, size_t msg_size) {
	if (msg_data == NULL || msg_size == 0 || msg_size > COMMS_CHANNEL_MSG_MAX || !s_is_open)
		return false;

	const size_t frame_size = msg_size + COMMS_CHANNEL_FRAME_PREAMBLE;
	const uint8_t preamble[COMMS_CHANNEL_FRAME_PREAMBLE] = {
		(uint8_t)(frame_size >> 8),
		(uint8_t)frame_size,
	};

	if (xSemaphoreTake(s_sock_lock, portMAX_DELAY) != pdTRUE)
		return false;

	bool sent = false;

	if (s_sock >= 0 && s_is_open) {
		sent = comms_ipv4_write(s_sock, preamble, sizeof(preamble), COMMS_IPV4_IO_TIMEOUT_MS) &&
			   comms_ipv4_write(s_sock, msg_data, msg_size, COMMS_IPV4_IO_TIMEOUT_MS);
	}

	xSemaphoreGive(s_sock_lock);

	// A half written frame desynchronises the stream, so the link has to go
	if (!sent)
		comms_ipv4_set_open(false);

	return sent;
}

bool comms_channel_ipv4_rx_raw_msg_cb(msg_rx_cb_t msg_rx_cb) {
	s_msg_rx_cb = msg_rx_cb;

	return true;
}
