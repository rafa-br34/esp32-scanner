#include "comms-ip-tcp.h"
#include "ctrl-status.h"

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <esp_log.h>
#include <esp_timer.h>

#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/semphr.h>
#include <freertos/task.h>


#define IP_TCP_TASK_STACK         6144 // The receive callback runs here, decode paths included
#define IP_TCP_TASK_PRIO          3
#define IP_TCP_CONNECT_TIMEOUT_MS 20000
#define IP_TCP_TX_TIMEOUT_MS      15000
#define IP_TCP_FRAME_TIMEOUT_MS   10000
#define IP_TCP_RETRY_DELAY_MS     1000
#define IP_TCP_STOP_TIMEOUT_MS    3000
#define IP_TCP_LOCK_TIMEOUT_MS    3000
#define IP_TCP_ADDR_TEXT_SIZE     48

#define IP_TCP_EV_CONNECTED _SCN_BIT(0)
#define IP_TCP_EV_TASK_DONE _SCN_BIT(1)
#define IP_TCP_EV_STOPPING  _SCN_BIT(2)


typedef enum {
	IP_TCP_WAIT_READY = 0,
	IP_TCP_WAIT_TIMEOUT,
	IP_TCP_WAIT_ERROR,
} ip_tcp_wait_t;

typedef enum {
	IP_TCP_READ_OK = 0,
	IP_TCP_READ_TIMEOUT,
	IP_TCP_READ_CLOSED,
	IP_TCP_READ_ERROR,
	IP_TCP_READ_ABORTED,
} ip_tcp_read_t;


/*
 *
 * Time helpers
 *
 */

static uint32_t ip_tcp_now_ms(void) {
	return (uint32_t)(esp_timer_get_time() / 1000);
}

// Milliseconds left until a deadline, 0 once it has passed.
// The subtraction is signed on purpose so both values are allowed to wrap.
static uint32_t ip_tcp_ms_until(uint32_t deadline) {
	const int32_t remaining = (int32_t)(deadline - ip_tcp_now_ms());

	return remaining > 0 ? (uint32_t)remaining : 0;
}

static uint32_t ip_tcp_poll_ms(const conn_state_t* state) {
	return state->poll_time_ms != 0 ? state->poll_time_ms : IP_TCP_POLL_DEFAULT_MS;
}

static uint32_t ip_tcp_slice_ms(const conn_state_t* state, uint32_t time_left) {
	const uint32_t poll_time_ms = ip_tcp_poll_ms(state);

	return time_left < poll_time_ms ? time_left : poll_time_ms;
}


/*
 *
 * Address parsing
 *
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static bool parse_inet_addr(const char* addr, uint16_t port, int af_type, void* dst_sockaddr) {
	void* dst_addr;

	if (af_type == AF_INET) {
		struct sockaddr_in* saddr = (struct sockaddr_in*)dst_sockaddr;

		memset(saddr, 0, sizeof(*saddr)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		saddr->sin_family = (sa_family_t)af_type;
		saddr->sin_port = htons(port);
		dst_addr = &saddr->sin_addr;
	}
	else if (af_type == AF_INET6) {
		struct sockaddr_in6* saddr = (struct sockaddr_in6*)dst_sockaddr;

		memset(saddr, 0, sizeof(*saddr)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		saddr->sin6_family = (sa_family_t)af_type;
		saddr->sin6_port = htons(port);
		dst_addr = &saddr->sin6_addr;
	}
	else {
		ESP_LOGE(LOG_TAG, "Unsupported address family %d", af_type);
		return false;
	}

	const int result = inet_pton(af_type, addr, dst_addr);

	if (result != 1) {
		ESP_LOGE(LOG_TAG, "Unable to parse address \"%s\": result %d errno %d", addr, result, errno);
		return false;
	}

	return true;
}


/*
 *
 * Socket helpers
 *
 */

static bool ip_tcp_socket_create(conn_state_t* state) {
	const int sock = socket(state->address_family, SOCK_STREAM, IPPROTO_IP);

	if (sock < 0) {
		ESP_LOGE(LOG_TAG, "Unable to create a socket: errno %d", errno);
		return false;
	}

	state->sock_handle = sock;

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static bool ip_tcp_socket_set_nonblocking(int sock) {
	const int flags = fcntl(sock, F_GETFL, 0);

	if (flags < 0) {
		ESP_LOGE(LOG_TAG, "Unable to read the socket flags: errno %d", errno);
		return false;
	}

	if (fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
		ESP_LOGE(LOG_TAG, "Unable to make the socket non-blocking: errno %d", errno);
		return false;
	}

	return true;
}

static void ip_tcp_socket_set_nodelay(int sock) {
	const int enabled = 1;

	if (setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) != 0)
		ESP_LOGW(LOG_TAG, "Unable to disable Nagle: errno %d", errno);
}

static void ip_tcp_socket_close(int sock) {
	if (sock < 0)
		return;

	shutdown(sock, SHUT_RDWR);
	close(sock);
}

// Signals are retried unless the deadline ran out, so a caller never has to tell a short read from an interrupted
// one.
// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static ip_tcp_wait_t ip_tcp_socket_wait(int sock, bool for_write, uint32_t timeout_ms) {
	if (sock < 0 || sock >= FD_SETSIZE) {
		ESP_LOGE(LOG_TAG, "Invalid socket %d for select", sock);
		return IP_TCP_WAIT_ERROR;
	}

	const uint32_t deadline = ip_tcp_now_ms() + timeout_ms;

	for (;;) {
		fd_set set;
		struct timeval timeout;

		FD_ZERO(&set);
		FD_SET(sock, &set);

		const uint32_t time_left = ip_tcp_ms_until(deadline);

		timeout.tv_sec = (long)(time_left / 1000);
		timeout.tv_usec = (long)((time_left % 1000) * 1000);

		const int result = select(
			sock + 1,
			for_write ? NULL : &set,
			for_write ? &set : NULL,
			NULL,
			&timeout
		);

		if (result > 0)
			return IP_TCP_WAIT_READY;
		if (result == 0)
			return IP_TCP_WAIT_TIMEOUT;

		if (errno == EINTR) {
			if (ip_tcp_ms_until(deadline) > 0)
				continue;

			return IP_TCP_WAIT_TIMEOUT;
		}

		ESP_LOGE(LOG_TAG, "select failed: errno %d", errno);
		return IP_TCP_WAIT_ERROR;
	}
}

// The link is non-blocking, so every wait is bounded by the deadline and by the poll period, which is what lets
// close/drop interrupt a send that is stuck on a full window.
// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static bool ip_tcp_socket_send_all(
	conn_state_t* state,
	int sock,
	const void* msg_data,
	size_t msg_size,
	uint32_t deadline
) {
	const uint8_t* cursor = (const uint8_t*)msg_data;
	size_t bytes_left = msg_size;

	while (bytes_left > 0) {
		if (!state->conn_enable || state->drop_requested) {
			ESP_LOGD(LOG_TAG, "Send aborted, the link is going down");
			return false;
		}

		const uint32_t time_left = ip_tcp_ms_until(deadline);

		if (time_left == 0) {
			ESP_LOGW(
				LOG_TAG,
				"Send timed out with %u of %u bytes written",
				(unsigned)(msg_size - bytes_left),
				(unsigned)msg_size
			);
			return false;
		}

		const ip_tcp_wait_t wait = ip_tcp_socket_wait(sock, true, ip_tcp_slice_ms(state, time_left));

		if (wait == IP_TCP_WAIT_ERROR)
			return false;
		if (wait == IP_TCP_WAIT_TIMEOUT)
			continue;

		const ssize_t sent = send(sock, cursor, bytes_left, 0);

		if (sent < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
				continue;

			ESP_LOGE(LOG_TAG, "Send failed: errno %d", errno);
			return false;
		}

		if (sent == 0) {
			ESP_LOGW(LOG_TAG, "Send returned 0 with %u bytes left", (unsigned)bytes_left);
			return false;
		}

		cursor += sent;
		bytes_left -= (size_t)sent;
	}

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static ip_tcp_read_t ip_tcp_socket_read_all(
	conn_state_t* state,
	uint8_t* buffer,
	size_t size,
	uint32_t timeout_ms
) {
	const uint32_t deadline = ip_tcp_now_ms() + timeout_ms;
	size_t received = 0;

	while (received < size) {
		if (!state->conn_enable || state->drop_requested)
			return IP_TCP_READ_ABORTED;

		const uint32_t time_left = ip_tcp_ms_until(deadline);

		if (time_left == 0)
			return IP_TCP_READ_TIMEOUT;

		const ip_tcp_wait_t wait = ip_tcp_socket_wait(
			state->sock_handle,
			false,
			ip_tcp_slice_ms(state, time_left)
		);

		if (wait == IP_TCP_WAIT_ERROR)
			return IP_TCP_READ_ERROR;
		if (wait == IP_TCP_WAIT_TIMEOUT)
			continue;

		const ssize_t count = recv(state->sock_handle, &buffer[received], size - received, 0);

		if (count > 0) {
			received += (size_t)count;
			continue;
		}

		if (count == 0)
			return IP_TCP_READ_CLOSED;

		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			continue;

		ESP_LOGE(LOG_TAG, "Receive failed: errno %d", errno);
		return IP_TCP_READ_ERROR;
	}

	return IP_TCP_READ_OK;
}

// An idle link must not time out, so the first byte waits forever. Assembling a frame that already started is
// bounded, which keeps a peer from pinning the receive path by trickling a size field.
static ip_tcp_read_t ip_tcp_socket_read_head(conn_state_t* state, uint8_t* frame) {
	for (;;) {
		if (!state->conn_enable || state->drop_requested)
			return IP_TCP_READ_ABORTED;

		const ip_tcp_wait_t wait = ip_tcp_socket_wait(state->sock_handle, false, ip_tcp_poll_ms(state));

		if (wait == IP_TCP_WAIT_READY)
			break;
		if (wait == IP_TCP_WAIT_ERROR)
			return IP_TCP_READ_ERROR;
	}

	return ip_tcp_socket_read_all(state, frame, IP_TCP_FRAME_SIZE_FIELD, IP_TCP_FRAME_TIMEOUT_MS);
}


/*
 *
 * Link state
 *
 */

// Only a connected socket is published: senders check the event bit under the same lock, so the handle and the bit
// can never disagree for long enough to write into a connecting socket. Once published, the optional handshake
// callback runs in this task before the framed receive loop starts.
// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static bool ip_tcp_link_publish(conn_state_t* state) {
	if (xSemaphoreTake(state->sock_lock, pdMS_TO_TICKS(IP_TCP_LOCK_TIMEOUT_MS)) != pdTRUE) {
		ESP_LOGE(LOG_TAG, "Socket lock is busy, refusing the new link");
		return false;
	}

	const bool is_enabled = state->conn_enable && !state->drop_requested;

	if (is_enabled)
		xEventGroupSetBits(state->conn_events, IP_TCP_EV_CONNECTED);

	xSemaphoreGive(state->sock_lock);

	return is_enabled;
}

static void ip_tcp_link_teardown(conn_state_t* state) {
	if (state->sock_lock == NULL)
		return;

	xSemaphoreTake(state->sock_lock, portMAX_DELAY);

	const bool was_connected = (xEventGroupGetBits(state->conn_events) & IP_TCP_EV_CONNECTED) != 0;

	xEventGroupClearBits(state->conn_events, IP_TCP_EV_CONNECTED);

	if (state->sock_handle >= 0) {
		ip_tcp_socket_close(state->sock_handle);
		state->sock_handle = -1;
	}

	xSemaphoreGive(state->sock_lock);

	if (was_connected)
		ESP_LOGI(LOG_TAG, "Control link closed");
}


/*
 *
 * Receive path
 *
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static void ip_tcp_rx_loop(conn_state_t* state) {
	for (;;) {
		const ip_tcp_read_t head_result = ip_tcp_socket_read_head(state, state->recv_buffer_data);

		if (head_result == IP_TCP_READ_ABORTED)
			return;

		if (head_result == IP_TCP_READ_CLOSED) {
			ESP_LOGI(LOG_TAG, "Peer closed the control link");
			return;
		}

		if (head_result != IP_TCP_READ_OK) {
			ESP_LOGW(LOG_TAG, "Unable to read a frame size (%d)", (int)head_result);
			return;
		}

		const size_t frame_size =
			((size_t)state->recv_buffer_data[0] << 8) | (size_t)state->recv_buffer_data[1];

		// An empty frame is not worth a round trip, and a truncated one leaves the stream out of sync
		if (frame_size <= IP_TCP_FRAME_SIZE_FIELD) {
			ESP_LOGW(LOG_TAG, "Invalid %u byte frame, rebuilding the link", (unsigned)frame_size);
			return;
		}

		if (frame_size > state->recv_buffer_size) {
			ESP_LOGW(
				LOG_TAG,
				"%u byte frame is larger than the %u byte receive buffer",
				(unsigned)frame_size,
				(unsigned)state->recv_buffer_size
			);
			return;
		}

		const size_t body_size = frame_size - IP_TCP_FRAME_SIZE_FIELD;
		const ip_tcp_read_t body_result = ip_tcp_socket_read_all(
			state,
			&state->recv_buffer_data[IP_TCP_FRAME_SIZE_FIELD],
			body_size,
			IP_TCP_FRAME_TIMEOUT_MS
		);

		if (body_result != IP_TCP_READ_OK) {
			if (body_result != IP_TCP_READ_ABORTED)
				ESP_LOGW(LOG_TAG, "Unable to read a %u byte frame (%d)", (unsigned)frame_size, (int)body_result);
			return;
		}

		if (state->message_rx_cb != NULL)
			state->message_rx_cb(state->recv_buffer_data, frame_size);
	}
}


/*
 *
 * Connection path
 *
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static bool ip_tcp_connect_wait(conn_state_t* state, int sock) {
	const uint32_t deadline = ip_tcp_now_ms() + IP_TCP_CONNECT_TIMEOUT_MS;

	for (;;) {
		if (!state->conn_enable || state->drop_requested)
			return false;

		const uint32_t time_left = ip_tcp_ms_until(deadline);

		if (time_left == 0) {
			ESP_LOGW(LOG_TAG, "Connection timed out after %u ms", (unsigned)IP_TCP_CONNECT_TIMEOUT_MS);
			return false;
		}

		const ip_tcp_wait_t wait = ip_tcp_socket_wait(sock, true, ip_tcp_slice_ms(state, time_left));

		if (wait == IP_TCP_WAIT_READY)
			return true;
		if (wait == IP_TCP_WAIT_ERROR)
			return false;
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static void ip_tcp_log_connected(const conn_state_t* state) {
	char addr_text[IP_TCP_ADDR_TEXT_SIZE] = {0};
	const void* raw_addr;
	uint16_t port;

	if (state->address_family == AF_INET) {
		raw_addr = &state->dst_addr.v4.sin_addr;
		port = ntohs(state->dst_addr.v4.sin_port);
	}
	else {
		raw_addr = &state->dst_addr.v6.sin6_addr;
		port = ntohs(state->dst_addr.v6.sin6_port);
	}

	if (inet_ntop(state->address_family, raw_addr, addr_text, sizeof(addr_text)) == NULL) {
		ESP_LOGI(LOG_TAG, "Connected to the control host");
		return;
	}

	ESP_LOGI(LOG_TAG, "Connected to %s:%u", addr_text, (unsigned)port);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static bool ip_tcp_connect_once(conn_state_t* state) {
	if (!ip_tcp_socket_create(state))
		return false;

	const int sock = state->sock_handle;

	if (!ip_tcp_socket_set_nonblocking(sock))
		return false;

	const struct sockaddr* sock_addr;
	socklen_t sock_addr_size;

	if (state->address_family == AF_INET) {
		sock_addr = (const struct sockaddr*)&state->dst_addr.v4;
		sock_addr_size = sizeof(state->dst_addr.v4);
	}
	else {
		sock_addr = (const struct sockaddr*)&state->dst_addr.v6;
		sock_addr_size = sizeof(state->dst_addr.v6);
	}

	const int result = connect(sock, sock_addr, sock_addr_size);

	if (result != 0) {
		if (errno != EINPROGRESS && errno != EALREADY && errno != EWOULDBLOCK && errno != EINTR) {
			ESP_LOGE(LOG_TAG, "Unable to connect: errno %d", errno);
			return false;
		}

		if (!ip_tcp_connect_wait(state, sock))
			return false;
	}

	int so_error = 0;
	socklen_t so_error_size = sizeof(so_error);

	if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &so_error_size) != 0) {
		ESP_LOGE(LOG_TAG, "Unable to read the socket error: errno %d", errno);
		return false;
	}

	if (so_error != 0) {
		ESP_LOGW(LOG_TAG, "Connection failed: errno %d", so_error);
		return false;
	}

	ip_tcp_socket_set_nodelay(sock);

	if (!ip_tcp_link_publish(state))
		return false;

	if (state->handshake_cb != NULL && !state->handshake_cb(state))
		return false;

	ip_tcp_log_connected(state);

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static void ip_tcp_conn_task(void* task_param) {
	conn_state_t* state = (conn_state_t*)task_param;

	ESP_LOGI(LOG_TAG, "TCP transport task started");

	while (state->conn_enable) {
		state->drop_requested = false;

		if (ip_tcp_connect_once(state)) {
			ip_tcp_rx_loop(state);
		}
		else {
			status_curr_set(CTRL_STATUS_SYS_CONN_FAILED);
		}

		ip_tcp_link_teardown(state);

		if (!state->conn_enable)
			break;

		// A failed attempt or a link that died at once would otherwise spin on the host
		vTaskDelay(pdMS_TO_TICKS(IP_TCP_RETRY_DELAY_MS));
	}

	ip_tcp_link_teardown(state);
	xEventGroupSetBits(state->conn_events, IP_TCP_EV_TASK_DONE);

	ESP_LOGI(LOG_TAG, "TCP transport task stopped");
	vTaskDelete(NULL);
}


/*
 *
 * Public API
 *
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
void ip_tcp_init(conn_state_t* state) {
	if (state == NULL)
		return;

	if (state->sock_lock != NULL || state->conn_events != NULL) {
		ESP_LOGW(LOG_TAG, "The transport is already initialised");
		return;
	}

	state->sock_handle = -1;
	state->conn_task = NULL;
	state->conn_enable = false;
	state->drop_requested = false;
	state->message_rx_cb = NULL;
	state->handshake_cb = NULL;
	state->address_family = AF_UNSPEC;

	if (state->poll_time_ms == 0)
		state->poll_time_ms = IP_TCP_POLL_DEFAULT_MS;

	state->sock_lock = xSemaphoreCreateMutex();
	state->conn_events = xEventGroupCreate();

	if (state->sock_lock == NULL || state->conn_events == NULL) {
		ESP_LOGE(LOG_TAG, "No memory for the TCP transport primitives");

		if (state->sock_lock != NULL) {
			vSemaphoreDelete(state->sock_lock);
			state->sock_lock = NULL;
		}

		if (state->conn_events != NULL) {
			vEventGroupDelete(state->conn_events);
			state->conn_events = NULL;
		}
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
void ip_tcp_deinit(conn_state_t* state) {
	if (state == NULL)
		return;

	if (state->conn_task != NULL && xTaskGetCurrentTaskHandle() == state->conn_task) {
		ESP_LOGE(LOG_TAG, "Refusing to deinit the transport from its own receive task");
		return;
	}

	ip_tcp_close(state);

	// The task owns the socket and is the last thing to touch the primitives, so freeing them while it runs would
	// leave it with dangling handles
	if (state->conn_task != NULL) {
		ESP_LOGE(LOG_TAG, "The transport task is still running, refusing to free its primitives");
		return;
	}

	if (state->sock_lock != NULL) {
		vSemaphoreDelete(state->sock_lock);
		state->sock_lock = NULL;
	}

	if (state->conn_events != NULL) {
		vEventGroupDelete(state->conn_events);
		state->conn_events = NULL;
	}

	state->sock_handle = -1;
	state->conn_enable = false;
	state->drop_requested = false;
	state->handshake_cb = NULL;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
bool ip_tcp_open(conn_state_t* state, int address_family, const char* host_addr, uint16_t host_port) {
	if (state == NULL || state->sock_lock == NULL || state->conn_events == NULL) {
		ESP_LOGE(LOG_TAG, "The transport is not initialised");
		return false;
	}

	if (host_addr == NULL || host_port == 0) {
		ESP_LOGE(LOG_TAG, "Invalid control host address or port");
		return false;
	}

	if (address_family != AF_INET
#if LWIP_IPV6
		&& address_family != AF_INET6
#endif
	) {
		ESP_LOGE(LOG_TAG, "Unsupported address family %d", address_family);
		return false;
	}

	if (state->recv_buffer_data == NULL || state->recv_buffer_size < IP_TCP_MSG_MIN) {
		ESP_LOGE(LOG_TAG, "The receive buffer is missing or too small for one frame");
		return false;
	}

	if (state->conn_task != NULL || state->conn_enable) {
		ESP_LOGW(LOG_TAG, "The transport is already open");
		return false;
	}

	if (!parse_inet_addr(host_addr, host_port, address_family, &state->dst_addr)) {
		ESP_LOGE(LOG_TAG, "Won't continue the connection attempt");
		return false;
	}

	state->address_family = address_family;
	state->drop_requested = false;
	state->conn_enable = true;

	xEventGroupClearBits(state->conn_events, IP_TCP_EV_CONNECTED | IP_TCP_EV_TASK_DONE | IP_TCP_EV_STOPPING);

	const BaseType_t task_created = xTaskCreate(
		ip_tcp_conn_task,
		"ip_tcp_conn",
		IP_TCP_TASK_STACK,
		state,
		IP_TCP_TASK_PRIO,
		&state->conn_task
	);

	if (task_created != pdPASS) {
		ESP_LOGE(LOG_TAG, "No memory for the TCP transport task");
		state->conn_enable = false;
		state->conn_task = NULL;
		return false;
	}

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
void ip_tcp_close(conn_state_t* state) {
	if (state == NULL)
		return;

	state->conn_enable = false;
	state->drop_requested = true;

	if (state->conn_events != NULL)
		xEventGroupSetBits(state->conn_events, IP_TCP_EV_STOPPING);

	if (state->conn_task == NULL)
		return;

	if (xTaskGetCurrentTaskHandle() == state->conn_task) {
		// The task cannot wait for itself: it stops as soon as the callback returns, but the shutdown is only
		// joined from another task
		ESP_LOGE(LOG_TAG, "Stopping the transport from its own receive task, close it from another task to join");
		return;
	}

	const EventBits_t bits = xEventGroupWaitBits(
		state->conn_events,
		IP_TCP_EV_TASK_DONE,
		pdTRUE,
		pdFALSE,
		pdMS_TO_TICKS(IP_TCP_STOP_TIMEOUT_MS)
	);

	if ((bits & IP_TCP_EV_TASK_DONE) == 0) {
		ESP_LOGE(LOG_TAG, "The transport task did not stop within %u ms", (unsigned)IP_TCP_STOP_TIMEOUT_MS);
		return;
	}

	state->conn_task = NULL;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
void ip_tcp_drop(conn_state_t* state) {
	if (state == NULL)
		return;

	state->drop_requested = true;

	if (state->sock_lock == NULL || state->conn_events == NULL)
		return;

	if (xSemaphoreTake(state->sock_lock, pdMS_TO_TICKS(IP_TCP_LOCK_TIMEOUT_MS)) != pdTRUE) {
		ESP_LOGW(LOG_TAG, "Socket lock is busy, the receive loop will rebuild the link");
		return;
	}

	const bool is_connected = (xEventGroupGetBits(state->conn_events) & IP_TCP_EV_CONNECTED) != 0;

	if (is_connected && state->sock_handle >= 0) {
		ESP_LOGW(LOG_TAG, "Dropping the control link to rebuild the session");

		// The session is gone even before the receive loop notices, so stop advertising it as open
		xEventGroupClearBits(state->conn_events, IP_TCP_EV_CONNECTED);
		shutdown(state->sock_handle, SHUT_RDWR);
	}

	xSemaphoreGive(state->sock_lock);
}

bool ip_tcp_is_open(conn_state_t* state) {
	if (state == NULL || state->conn_events == NULL || !state->conn_enable)
		return false;

	return (xEventGroupGetBits(state->conn_events) & IP_TCP_EV_CONNECTED) != 0;
}

bool ip_tcp_wait_open(conn_state_t* state, TickType_t ticks) {
	if (state == NULL || state->conn_events == NULL || !state->conn_enable)
		return false;

	const EventBits_t bits = xEventGroupWaitBits(
		state->conn_events,
		IP_TCP_EV_CONNECTED | IP_TCP_EV_STOPPING,
		pdFALSE,
		pdFALSE,
		ticks
	);

	return (bits & IP_TCP_EV_CONNECTED) != 0 && state->conn_enable;
}

void ip_tcp_msg_rx_cb(conn_state_t* state, ip_tcp_msg_rx_cb_t message_rx_cb) {
	if (state == NULL)
		return;

	state->message_rx_cb = message_rx_cb;
}

void ip_tcp_handshake_cb(conn_state_t* state, ip_tcp_handshake_cb_t handshake_cb) {
	if (state == NULL)
		return;

	state->handshake_cb = handshake_cb;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool ip_tcp_handshake_tx(conn_state_t* state, const void* data, size_t size) {
	if (state == NULL || state->sock_handle < 0 || data == NULL || size == 0) {
		ESP_LOGE(LOG_TAG, "Invalid raw handshake TX arguments");
		return false;
	}

	const uint32_t deadline = ip_tcp_now_ms() + IP_TCP_TX_TIMEOUT_MS;

	return ip_tcp_socket_send_all(state, state->sock_handle, data, size, deadline);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool ip_tcp_handshake_rx(conn_state_t* state, void* data, size_t size, uint32_t timeout_ms) {
	if (state == NULL || state->sock_handle < 0 || data == NULL || size == 0) {
		ESP_LOGE(LOG_TAG, "Invalid raw handshake RX arguments");
		return false;
	}

	return ip_tcp_socket_read_all(state, data, size, timeout_ms) == IP_TCP_READ_OK;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
bool ip_tcp_msg_tx(conn_state_t* state, const void* msg_data, size_t msg_size) {
	if (state == NULL || state->sock_lock == NULL || state->conn_events == NULL || msg_data == NULL)
		return false;

	if (msg_size < IP_TCP_MSG_MIN || msg_size > IP_TCP_MSG_MAX) {
		ESP_LOGE(LOG_TAG, "A %u byte message is not a frame", (unsigned)msg_size);
		return false;
	}

	const uint8_t* frame = (const uint8_t*)msg_data;
	const size_t declared_size = ((size_t)frame[0] << 8) | (size_t)frame[1];

	if (declared_size != msg_size) {
		ESP_LOGE(
			LOG_TAG,
			"Frame size field says %u bytes but %u were given",
			(unsigned)declared_size,
			(unsigned)msg_size
		);
		return false;
	}

	if (xSemaphoreTake(state->sock_lock, pdMS_TO_TICKS(IP_TCP_TX_TIMEOUT_MS)) != pdTRUE) {
		ESP_LOGW(LOG_TAG, "Socket lock is busy, dropping a %u byte message", (unsigned)msg_size);
		return false;
	}

	const bool is_connected = state->sock_handle >= 0 &&
							  (xEventGroupGetBits(state->conn_events) & IP_TCP_EV_CONNECTED) != 0;

	if (!is_connected) {
		ESP_LOGD(LOG_TAG, "No control link, dropping a %u byte message", (unsigned)msg_size);
		xSemaphoreGive(state->sock_lock);
		return false;
	}

	const int sock = state->sock_handle;
	const uint32_t deadline = ip_tcp_now_ms() + IP_TCP_TX_TIMEOUT_MS;

	const bool is_sent = ip_tcp_socket_send_all(state, sock, frame, msg_size, deadline);

	if (!is_sent) {
		// A frame that failed halfway leaves the stream unsynchronised, so the only way back is a fresh link
		state->drop_requested = true;
		shutdown(sock, SHUT_RDWR);
	}

	xSemaphoreGive(state->sock_lock);

	return is_sent;
}
