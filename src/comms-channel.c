#include "comms-channel.h"

#include <string.h>

#include <arpa/inet.h>
#include <esp_log.h>
#include <freertos/event_groups.h>
#include <freertos/semphr.h>


#define COMMS_CHANNEL_TASK_STACK       4096
#define COMMS_CHANNEL_TASK_PRIO        3
#define COMMS_CHANNEL_TASK_POLL_MS     20
#define COMMS_CHANNEL_JOIN_TIMEOUT_MS  10000
#define COMMS_CHANNEL_HOST_MAX_SIZE    64
#define COMMS_CHANNEL_HANDSHAKE_TIMEOUT_MS 15000

#define COMMS_EV_OPEN      _SCN_BIT(0)
#define COMMS_EV_STOPPED   _SCN_BIT(1)
#define COMMS_EV_TASK_DONE _SCN_BIT(2)


typedef struct {
	conn_state_t tcp;
	encap_session_t session;
	uint8_t tcp_rx_buffer[ENCAP_FRAME_MAX_SIZE];
	char host_addr[COMMS_CHANNEL_HOST_MAX_SIZE];
	uint16_t host_port;
	uint8_t key[ENCAP_KEY_SIZE];
	comms_channel_type_t channel_type;
	comms_msg_rx_cb_t rx_cb;
	SemaphoreHandle_t lock;
	EventGroupHandle_t events;
	TaskHandle_t task;
	bool active;
	bool session_linked;
	bool deferred_close;
} comms_state_t;

static comms_state_t s_channel;
// Set while a comms_close() issued from the transport task is finished by the channel task, so the public API
// stops touching the primitives before that task releases them.
static volatile bool s_cleanup_pending;


/*
 *
 * Locked state helpers (the caller owns s_channel.lock)
 *
 */

static bool comms_is_open_locked(void) {
	return s_channel.active && s_channel.session.established && ip_tcp_is_open(&s_channel.tcp);
}

static void comms_reset_session_locked(void) {
	encap_prepare(&s_channel.session);
	crypto_zero_sizeof(s_channel.session.preshared_key);
	s_channel.session_linked = false;
	xEventGroupClearBits(s_channel.events, COMMS_EV_OPEN);
}

static void comms_init_session_locked(void) {
	encap_prepare(&s_channel.session);
	memcpy(s_channel.session.preshared_key, s_channel.key, ENCAP_KEY_SIZE); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	s_channel.session_linked = true;
}

static bool comms_cleanup_is_pending(void) {
	return __atomic_load_n(&s_cleanup_pending, __ATOMIC_ACQUIRE);
}

static void comms_cleanup_set_pending(bool pending) {
	__atomic_store_n(&s_cleanup_pending, pending, __ATOMIC_RELEASE);
}

static void comms_clear_state(bool keep_callback) {
	const comms_msg_rx_cb_t rx_cb = s_channel.rx_cb;

	crypto_zero(&s_channel, sizeof(s_channel));

	if (keep_callback)
		s_channel.rx_cb = rx_cb;
}


/*
 *
 * Session handshake (transport task, right after every TCP connect)
 *
 */

// The nonces are exchanged as raw bytes, before the framed/encrypted stream starts.
// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static bool comms_handshake(conn_state_t* tcp) {
	if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) != pdTRUE)
		return false;

	bool is_ok = s_channel.active;

	if (is_ok) {
		comms_init_session_locked();

		uint8_t local_nonce[ENCAP_NONCE_SIZE];
		encap_get_src_nonce(&s_channel.session, local_nonce);

		if (!ip_tcp_handshake_tx(tcp, local_nonce, sizeof(local_nonce))) {
			ESP_LOGW(LOG_TAG, "Unable to send the session nonce");
			is_ok = false;
		}
		else {
			uint8_t peer_nonce[ENCAP_NONCE_SIZE];

			if (!ip_tcp_handshake_rx(tcp, peer_nonce, sizeof(peer_nonce), COMMS_CHANNEL_HANDSHAKE_TIMEOUT_MS)) {
				ESP_LOGW(LOG_TAG, "Unable to receive the peer session nonce");
				is_ok = false;
			}
			else {
				encap_set_dst_nonce(&s_channel.session, peer_nonce);
				is_ok = encap_establish(&s_channel.session);

				if (is_ok) {
					xEventGroupSetBits(s_channel.events, COMMS_EV_OPEN);
					ESP_LOGI(LOG_TAG, "Control session established");
				}
				else {
					ESP_LOGW(LOG_TAG, "Unable to establish the control session");
				}
			}
		}
	}

	if (!is_ok && s_channel.active)
		comms_reset_session_locked();

	xSemaphoreGive(s_channel.lock);

	return is_ok;
}


/*
 *
 * Receive path (transport task)
 *
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void comms_tcp_rx_handler(const void* msg_data, size_t msg_size) {
	const uint8_t* frame = (const uint8_t*)msg_data;
	encap_msg_buf_t plain = {0};
	comms_msg_rx_cb_t rx_cb = NULL;
	bool has_plain = false;

	if (frame == NULL)
		return;

	if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) != pdTRUE)
		return;

	if (!s_channel.active) {
		xSemaphoreGive(s_channel.lock);
		return;
	}

	if (s_channel.session.established) {
		const encap_result_t result = encap_message_decapsulate(&s_channel.session, frame, msg_size, &plain);

		if (result == ENCAP_RES_OKAY) {
			rx_cb = s_channel.rx_cb;

			if (rx_cb != NULL)
				has_plain = true;
			else
				encap_free(&plain);
		}
		else {
			ESP_LOGW(LOG_TAG, "Invalid control frame (%d), rebuilding the link", (int)result);
			comms_reset_session_locked();
			ip_tcp_drop(&s_channel.tcp);
		}
	}
	else {
		ESP_LOGW(
			LOG_TAG,
			"Unexpected %u byte frame before the session is established, rebuilding the link",
			(unsigned)msg_size
		);
		comms_reset_session_locked();
		ip_tcp_drop(&s_channel.tcp);
	}

	xSemaphoreGive(s_channel.lock);

	// Never call into application code with the channel lock held: it may call back into the channel.
	if (has_plain) {
		rx_cb(plain.msg_data, plain.msg_size);
		encap_free(&plain);
	}
}


/*
 *
 * Channel task: watches for link loss
 *
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void comms_service_link_locked(void) {
	if (!ip_tcp_is_open(&s_channel.tcp)) {
		// Losing the link invalidates the session; the next link has to start over from a fresh nonce exchange.
		if (s_channel.session_linked || s_channel.session.established)
			comms_reset_session_locked();
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void comms_channel_task(void* task_arg) {
	_SCN_UNUSED(task_arg);

	const TickType_t poll_ticks = pdMS_TO_TICKS(COMMS_CHANNEL_TASK_POLL_MS);
	ESP_LOGI(LOG_TAG, "Control channel task started");

	for (;;) {
		bool stay_active;

		if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) != pdTRUE)
			break;

		stay_active = s_channel.active;

		if (stay_active)
			comms_service_link_locked();

		xSemaphoreGive(s_channel.lock);

		if (!stay_active)
			break;

		ulTaskNotifyTake(pdTRUE, poll_ticks > 0 ? poll_ticks : 1);
	}

	bool deferred = false;

	if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) == pdTRUE) {
		s_channel.task = NULL;
		deferred = s_channel.deferred_close;

		if (!deferred)
			xEventGroupSetBits(s_channel.events, COMMS_EV_TASK_DONE);

		xSemaphoreGive(s_channel.lock);
	}

	if (!deferred) {
		ESP_LOGI(LOG_TAG, "Control channel task stopped");
		vTaskDelete(NULL);
		return;
	}

	// comms_close() was called from the transport task, which cannot join itself. It marked the channel for
	// deferred cleanup, so this task joins the transport and releases every primitive once it is gone.
	ESP_LOGI(LOG_TAG, "Finalizing the control channel shutdown");
	ip_tcp_close(&s_channel.tcp);

	if (s_channel.tcp.conn_task != NULL) {
		ESP_LOGE(LOG_TAG, "Unable to join the TCP transport, keeping the channel primitives allocated");
		vTaskDelete(NULL);
		return;
	}

	ip_tcp_deinit(&s_channel.tcp);
	vSemaphoreDelete(s_channel.lock);
	vEventGroupDelete(s_channel.events);
	crypto_zero(&s_channel, sizeof(s_channel));
	comms_cleanup_set_pending(false);
	vTaskDelete(NULL);
}


/*
 *
 * Public API
 *
 */

void comms_msg_rx_cb(comms_msg_rx_cb_t message_rx_cb) {
	if (comms_cleanup_is_pending())
		return;

	if (s_channel.lock != NULL && xSemaphoreTake(s_channel.lock, portMAX_DELAY) == pdTRUE) {
		s_channel.rx_cb = message_rx_cb;
		xSemaphoreGive(s_channel.lock);
		return;
	}

	s_channel.rx_cb = message_rx_cb;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool comms_open(const comms_channel_config_t* config) {
	if (config == NULL || config->host_addr == NULL || config->host_addr[0] == '\0') {
		ESP_LOGE(LOG_TAG, "Invalid control channel configuration");
		return false;
	}

	if (config->host_port == 0) {
		ESP_LOGE(LOG_TAG, "Invalid control channel port");
		return false;
	}

	uint8_t key_or = 0;

	for (size_t idx = 0; idx < ENCAP_KEY_SIZE; idx++)
		key_or |= config->key[idx];

	if (key_or == 0) {
		ESP_LOGE(LOG_TAG, "The control channel key is unset");
		return false;
	}

	if (comms_cleanup_is_pending()) {
		ESP_LOGW(LOG_TAG, "The control channel is still closing");
		return false;
	}

	if (s_channel.lock != NULL || s_channel.events != NULL || s_channel.task != NULL) {
		ESP_LOGW(LOG_TAG, "The control channel is already open");
		return false;
	}

	int address_family = AF_UNSPEC;
	comms_channel_type_t channel_type = COMMS_CHANNEL_TYPE_NONE;
	uint8_t addr_bin[16];

	if (inet_pton(AF_INET, config->host_addr, addr_bin) == 1) {
		address_family = AF_INET;
		channel_type = COMMS_CHANNEL_TYPE_TCP_IPV4;
	}
#if LWIP_IPV6
	else if (inet_pton(AF_INET6, config->host_addr, addr_bin) == 1) {
		address_family = AF_INET6;
		channel_type = COMMS_CHANNEL_TYPE_TCP_IPV6;
	}
#endif

	if (address_family == AF_UNSPEC) {
		ESP_LOGE(LOG_TAG, "Control host \"%s\" is not a valid IP address", config->host_addr);
		return false;
	}

	const size_t host_len = strlen(config->host_addr);

	if (host_len >= sizeof(s_channel.host_addr)) {
		ESP_LOGE(LOG_TAG, "Control host is too long");
		return false;
	}

	SemaphoreHandle_t lock = xSemaphoreCreateMutex();
	EventGroupHandle_t events = xEventGroupCreate();

	if (lock == NULL || events == NULL) {
		ESP_LOGE(LOG_TAG, "No memory for the control channel primitives");

		if (lock != NULL)
			vSemaphoreDelete(lock);
		if (events != NULL)
			vEventGroupDelete(events);

		return false;
	}

	memset(&s_channel.tcp, 0, sizeof(s_channel.tcp)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	s_channel.tcp.poll_time_ms = IP_TCP_POLL_DEFAULT_MS;
	s_channel.tcp.recv_buffer_data = s_channel.tcp_rx_buffer;
	s_channel.tcp.recv_buffer_size = sizeof(s_channel.tcp_rx_buffer);
	ip_tcp_init(&s_channel.tcp);

	if (s_channel.tcp.sock_lock == NULL || s_channel.tcp.conn_events == NULL) {
		ESP_LOGE(LOG_TAG, "Unable to initialize the TCP transport");
		vSemaphoreDelete(lock);
		vEventGroupDelete(events);
		memset(&s_channel.tcp, 0, sizeof(s_channel.tcp)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		return false;
	}

	memcpy(s_channel.host_addr, config->host_addr, host_len + 1); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	s_channel.host_port = config->host_port;
	memcpy(s_channel.key, config->key, ENCAP_KEY_SIZE); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	s_channel.channel_type = channel_type;
		memset(&s_channel.session, 0, sizeof(s_channel.session)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		s_channel.session_linked = false;
		s_channel.deferred_close = false;
	s_channel.lock = lock;
	s_channel.events = events;
	s_channel.task = NULL;
		xEventGroupClearBits(events, COMMS_EV_OPEN | COMMS_EV_STOPPED | COMMS_EV_TASK_DONE);
		ip_tcp_msg_rx_cb(&s_channel.tcp, comms_tcp_rx_handler);
		ip_tcp_handshake_cb(&s_channel.tcp, comms_handshake);

	s_channel.active = true;

	if (!ip_tcp_open(&s_channel.tcp, address_family, s_channel.host_addr, s_channel.host_port)) {
		ESP_LOGE(LOG_TAG, "Unable to start the TCP transport");
		s_channel.active = false;
		ip_tcp_close(&s_channel.tcp);
		ip_tcp_deinit(&s_channel.tcp);
		vSemaphoreDelete(s_channel.lock);
		vEventGroupDelete(s_channel.events);
		comms_clear_state(true);
		return false;
	}

	const BaseType_t task_created = xTaskCreate(
		comms_channel_task,
		"comms_chan",
		COMMS_CHANNEL_TASK_STACK,
		NULL,
		COMMS_CHANNEL_TASK_PRIO,
		&s_channel.task
	);

	if (task_created != pdPASS) {
		ESP_LOGE(LOG_TAG, "No memory for the control channel task");
		s_channel.active = false;
		ip_tcp_close(&s_channel.tcp);
		ip_tcp_deinit(&s_channel.tcp);
		vSemaphoreDelete(s_channel.lock);
		vEventGroupDelete(s_channel.events);
		comms_clear_state(true);
		return false;
	}

	ESP_LOGI(LOG_TAG, "Control channel opening %s:%u", s_channel.host_addr, (unsigned)s_channel.host_port);
	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
void comms_close(void) {
	if (comms_cleanup_is_pending())
		return;

	if (s_channel.lock == NULL) {
		s_channel.rx_cb = NULL;
		return;
	}

	// A user receive callback runs in the transport task; that task cannot join itself.
	const bool from_transport = s_channel.tcp.conn_task != NULL &&
								xTaskGetCurrentTaskHandle() == s_channel.tcp.conn_task;

	if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) == pdTRUE) {
		s_channel.active = false;
		comms_reset_session_locked();
		s_channel.rx_cb = NULL;
		s_channel.deferred_close = from_transport;

		if (from_transport)
			comms_cleanup_set_pending(true);

		xEventGroupSetBits(s_channel.events, COMMS_EV_STOPPED);

		if (s_channel.task != NULL)
			xTaskNotifyGive(s_channel.task);

		xSemaphoreGive(s_channel.lock);
	}

	ip_tcp_close(&s_channel.tcp);

	if (from_transport) {
		// The channel task observes deferred_close and finishes joining the transport and freeing everything.
		return;
	}

	const EventBits_t bits = xEventGroupWaitBits(
		s_channel.events,
		COMMS_EV_TASK_DONE,
		pdFALSE,
		pdFALSE,
		pdMS_TO_TICKS(COMMS_CHANNEL_JOIN_TIMEOUT_MS)
	);

	if ((bits & COMMS_EV_TASK_DONE) == 0) {
		ESP_LOGE(LOG_TAG, "Control channel task did not stop, keeping the channel primitives allocated");
		return;
	}

	if (s_channel.tcp.conn_task != NULL) {
		// The transport did not finish its first join window; try once more before giving up.
		ip_tcp_close(&s_channel.tcp);
	}

	if (s_channel.tcp.conn_task != NULL) {
		ESP_LOGE(LOG_TAG, "TCP transport task did not stop, keeping the channel primitives allocated");
		return;
	}

	ip_tcp_deinit(&s_channel.tcp);
	vSemaphoreDelete(s_channel.lock);
	vEventGroupDelete(s_channel.events);
	crypto_zero(&s_channel, sizeof(s_channel));
	ESP_LOGI(LOG_TAG, "Control channel closed");
}

void comms_drop(void) {
	if (comms_cleanup_is_pending() || s_channel.lock == NULL)
		return;

	if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) != pdTRUE)
		return;

	if (s_channel.active) {
		comms_reset_session_locked();
		ip_tcp_drop(&s_channel.tcp);

		if (s_channel.task != NULL)
			xTaskNotifyGive(s_channel.task);
	}

	xSemaphoreGive(s_channel.lock);
}

comms_channel_type_t comms_channel_type(void) {
	if (comms_cleanup_is_pending() || s_channel.lock == NULL)
		return COMMS_CHANNEL_TYPE_NONE;

	if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) != pdTRUE)
		return COMMS_CHANNEL_TYPE_NONE;

	const comms_channel_type_t type = comms_is_open_locked() ? s_channel.channel_type : COMMS_CHANNEL_TYPE_NONE;

	xSemaphoreGive(s_channel.lock);

	return type;
}

bool comms_is_open(void) {
	if (comms_cleanup_is_pending() || s_channel.lock == NULL)
		return false;

	if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) != pdTRUE)
		return false;

	const bool is_open = comms_is_open_locked();

	xSemaphoreGive(s_channel.lock);

	return is_open;
}

bool comms_wait_open(TickType_t ticks) {
	if (comms_cleanup_is_pending() || s_channel.events == NULL)
		return false;

	const TickType_t start = xTaskGetTickCount();

	for (;;) {
		if (comms_cleanup_is_pending())
			return false;

		if (comms_is_open())
			return true;

		const EventBits_t current = xEventGroupGetBits(s_channel.events);

		if ((current & COMMS_EV_STOPPED) != 0)
			return false;

		TickType_t wait_ticks = ticks;

		if (ticks != portMAX_DELAY) {
			const TickType_t elapsed = xTaskGetTickCount() - start;

			if (elapsed >= ticks)
				return false;

			wait_ticks = ticks - elapsed;
		}

		const EventBits_t bits = xEventGroupWaitBits(
			s_channel.events,
			COMMS_EV_OPEN | COMMS_EV_STOPPED,
			pdFALSE,
			pdFALSE,
			wait_ticks
		);

		if ((bits & COMMS_EV_STOPPED) != 0)
			return false;

		if ((bits & COMMS_EV_OPEN) != 0 && !comms_is_open()) {
			// The transport dropped before the channel task cleared the stale open bit; let the task catch up.
			vTaskDelay(1);
		}
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool comms_msg_tx(const void* msg_data, size_t msg_size) {
	if (msg_data == NULL || msg_size == 0 || msg_size > COMMS_CHANNEL_MSG_MAX)
		return false;

	if (comms_cleanup_is_pending() || s_channel.lock == NULL)
		return false;

	if (xSemaphoreTake(s_channel.lock, portMAX_DELAY) != pdTRUE)
		return false;

	bool sent = false;

	// Keep the lock from encapsulation through the write: the message counter belongs to the session and two
	// concurrent senders must reach the wire in the same order as they consume counter values.
	if (comms_is_open_locked()) {
		encap_msg_buf_t frame = {0};
		const encap_result_t result = encap_message_encapsulate(&s_channel.session, msg_data, msg_size, &frame);

		if (result == ENCAP_RES_OKAY) {
			sent = ip_tcp_msg_tx(&s_channel.tcp, frame.msg_data, frame.msg_size);
			encap_free(&frame);

			if (!sent) {
				ESP_LOGW(LOG_TAG, "Unable to send a %u byte message, rebuilding the link", (unsigned)msg_size);
				comms_reset_session_locked();
				ip_tcp_drop(&s_channel.tcp);
			}
		}
		else if (result == ENCAP_RES_RECONNECT) {
			ESP_LOGW(LOG_TAG, "Encapsulation asked for a reconnect, rebuilding the link");
			comms_reset_session_locked();
			ip_tcp_drop(&s_channel.tcp);
		}
		else {
			ESP_LOGE(LOG_TAG, "Unable to encapsulate a %u byte message (%d)", (unsigned)msg_size, (int)result);
		}
	}

	xSemaphoreGive(s_channel.lock);

	return sent;
}
