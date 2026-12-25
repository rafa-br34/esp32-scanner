#include "main-control-loop.h"

#include "crypto-common.h"
#include "ctrl-config.h"
#include "ctrl-ipv4range.h"
#include "ctrl-portrange.h"
#include "ctrl-status.h"
#include "main-scan.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <esp_log.h>
#include <esp_timer.h>

#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

/*
 * Control loop.
 *
 * The channel transport task only copies plaintext envelopes into the RX
 * queue; decoding, policy, NVS writes and channel sends all happen on the
 * control task. Host results arrive from the scan RX worker through a
 * separate bounded ring and leave it only once the ScanResponse carrying
 * them has been sent.
 */

#define CONTROL_TASK_STACK        6144 // NVS/config work and the decode path run on this stack
#define CONTROL_TASK_PRIO         6
#define CONTROL_TICK_MS           250
#define CONTROL_STATUS_PERIOD_MS  1000  // Heartbeat while there is nothing else to send
#define CONTROL_RX_DRAIN_GRACE_MS 10000 // Keep capturing late responses after TX finishes
#define CONTROL_STOP_TIMEOUT_MS   10000
#define CONTROL_RX_QUEUE_LEN      4
#define CONTROL_RX_BATCH          8
#define CONTROL_HOST_QUEUE_LEN    512
#define CONTROL_DRAIN_BATCHES     32 // Bounds the drain loops when results keep coming
#define CONTROL_CONFIG_FIELDS_MAX 5
#define CONTROL_PSK_HEX_LEN       64

#define CONTROL_ADDRESS_RANGES (sizeof(((ScanRequest*)0)->address_range) / sizeof(ValueRange))
#define CONTROL_PORT_RANGES    (sizeof(((ScanRequest*)0)->port_range) / sizeof(ValueRange))
#define CONTROL_HOST_ENTRIES   (sizeof(((ScanResponse*)0)->host_entries) / sizeof(HostEntry))

typedef struct {
	size_t size;
	uint8_t data[PROTOCOL_MESSAGE_MAX_SIZE];
} control_rx_message_t;

typedef struct {
	cfg_kv_list_t key;
	const char* value;
} control_config_field_t;

// Static: an Envelope is ~7 KiB, it must not live on a task stack
static Envelope s_tx_env;
static Envelope s_rx_env;
static uint8_t s_tx_buffer[PROTOCOL_MESSAGE_MAX_SIZE];

static TaskHandle_t s_task;
static volatile bool s_task_alive;
static volatile bool s_task_stop;

static SemaphoreHandle_t s_lifecycle_mutex;
static StaticSemaphore_t s_lifecycle_mutex_storage;
static SemaphoreHandle_t s_wake_sem;
static StaticSemaphore_t s_wake_sem_storage;
static SemaphoreHandle_t s_exit_sem;
static StaticSemaphore_t s_exit_sem_storage;
static portMUX_TYPE s_init_lock = portMUX_INITIALIZER_UNLOCKED;

static QueueHandle_t s_rx_queue;
// The channel calls the RX callback from its single transport task;
// xQueueSend() copies this staging item before returning.
static control_rx_message_t s_rx_staging;
static control_rx_message_t s_rx_msg;
static uint64_t s_rx_dropped;
static portMUX_TYPE s_rx_drop_lock = portMUX_INITIALIZER_UNLOCKED;

// Filled by one request at a time, on the control task
static ipv4range_spec_t s_address_specs[CONTROL_ADDRESS_RANGES];
static port_range_spec_t s_port_specs[CONTROL_PORT_RANGES];

static HostEntry s_host_queue[CONTROL_HOST_QUEUE_LEN];
static portMUX_TYPE s_host_queue_lock = portMUX_INITIALIZER_UNLOCKED;
static size_t s_host_queue_head;
static size_t s_host_queue_tail;
static size_t s_host_queue_count;
static uint64_t s_host_queue_dropped;

static ScanPhase s_phase;
static ScanRouteType s_scan_route;
static ScanProtoType s_scan_proto;
static uint32_t s_scan_request_id;
static uint64_t s_scan_deadline_us;
static uint64_t s_last_status_us;
static bool s_link_open;
static bool s_link_wait_final;
static uint64_t s_rx_drain_deadline_us;
static uint64_t s_pps_last_us;
static uint32_t s_pps_last_total;
static uint32_t s_pps_current;


/*
 * Helpers
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static bool control_sync_init(void) {
	portENTER_CRITICAL(&s_init_lock);

	if (s_lifecycle_mutex == NULL)
		s_lifecycle_mutex = xSemaphoreCreateMutexStatic(&s_lifecycle_mutex_storage);
	if (s_wake_sem == NULL)
		s_wake_sem = xSemaphoreCreateBinaryStatic(&s_wake_sem_storage);
	if (s_exit_sem == NULL)
		s_exit_sem = xSemaphoreCreateBinaryStatic(&s_exit_sem_storage);

	const bool is_ready = s_lifecycle_mutex != NULL && s_wake_sem != NULL && s_exit_sem != NULL;

	portEXIT_CRITICAL(&s_init_lock);

	if (!is_ready)
		ESP_LOGE(LOG_TAG, "No memory for the control loop primitives");

	return is_ready;
}

static void control_wake(void) {
	if (s_wake_sem != NULL)
		xSemaphoreGive(s_wake_sem);
}


/*
 * RX drop accounting
 */

static void control_rx_dropped_inc(void) {
	portENTER_CRITICAL(&s_rx_drop_lock);
	s_rx_dropped++;
	portEXIT_CRITICAL(&s_rx_drop_lock);
}

static uint64_t control_rx_dropped_reset(void) {
	uint64_t dropped;

	portENTER_CRITICAL(&s_rx_drop_lock);
	dropped = s_rx_dropped;
	s_rx_dropped = 0;
	portEXIT_CRITICAL(&s_rx_drop_lock);

	return dropped;
}


/*
 * Scan results queue
 */

static size_t control_host_queue_len(void) {
	size_t count;

	portENTER_CRITICAL(&s_host_queue_lock);
	count = s_host_queue_count;
	portEXIT_CRITICAL(&s_host_queue_lock);

	return count;
}

static void control_host_queue_push(const HostEntry* host_entry) {
	portENTER_CRITICAL(&s_host_queue_lock);

	if (s_host_queue_count == CONTROL_HOST_QUEUE_LEN) {
		s_host_queue_dropped++;
	}
	else {
		s_host_queue[s_host_queue_tail] = *host_entry;
		s_host_queue_tail = (s_host_queue_tail + 1) % CONTROL_HOST_QUEUE_LEN;
		s_host_queue_count++;
	}

	portEXIT_CRITICAL(&s_host_queue_lock);
}

// Copies without removing: entries only leave the queue once the response that
// carries them is on the wire.
static size_t control_host_queue_peek(HostEntry* host_entries, size_t max_count) {
	size_t count = 0;

	portENTER_CRITICAL(&s_host_queue_lock);

	for (size_t idx = 0; idx < max_count && idx < s_host_queue_count; idx++) {
		host_entries[count] = s_host_queue[(s_host_queue_head + idx) % CONTROL_HOST_QUEUE_LEN];
		count++;
	}

	portEXIT_CRITICAL(&s_host_queue_lock);

	return count;
}

static void control_host_queue_commit(size_t count) {
	portENTER_CRITICAL(&s_host_queue_lock);

	if (count > s_host_queue_count)
		count = s_host_queue_count;

	s_host_queue_head = (s_host_queue_head + count) % CONTROL_HOST_QUEUE_LEN;
	s_host_queue_count -= count;

	portEXIT_CRITICAL(&s_host_queue_lock);
}

// Drops every queued entry; the discarded entries are accounted as dropped.
static void control_host_queue_clear(void) {
	portENTER_CRITICAL(&s_host_queue_lock);

	s_host_queue_dropped += s_host_queue_count;
	s_host_queue_head = 0;
	s_host_queue_tail = 0;
	s_host_queue_count = 0;

	portEXIT_CRITICAL(&s_host_queue_lock);
}

static void control_host_queue_reset(void) {
	portENTER_CRITICAL(&s_host_queue_lock);

	s_host_queue_head = 0;
	s_host_queue_tail = 0;
	s_host_queue_count = 0;
	s_host_queue_dropped = 0;

	portEXIT_CRITICAL(&s_host_queue_lock);
}

// Reports and clears the drop counter, which is only ever logged
static uint64_t control_host_queue_dropped_reset(void) {
	uint64_t dropped;

	portENTER_CRITICAL(&s_host_queue_lock);
	dropped = s_host_queue_dropped;
	s_host_queue_dropped = 0;
	portEXIT_CRITICAL(&s_host_queue_lock);

	return dropped;
}


/*
 * State helpers
 */

static void control_reset_state(void) {
	s_phase = ScanPhase_SCAN_PHASE_IDLE;
	status_curr_set(CTRL_STATUS_SYS_IDLE);
	s_scan_route = ScanRouteType_SCAN_ROUTE_IPV4;
	s_scan_proto = ScanProtoType_SCAN_TCP_SCAN;
	s_scan_request_id = 0;
	s_scan_deadline_us = 0;
	s_rx_drain_deadline_us = 0;
	s_last_status_us = 0;
	s_link_open = false;
	s_link_wait_final = false;
	s_pps_last_us = 0;
	s_pps_last_total = 0;
	s_pps_current = 0;

	control_host_queue_reset();
	(void)control_rx_dropped_reset();
}

// Samples actual TX completion rate over ~250ms windows. This follows the scan
// counter rather than the requested throttler target, so unlimited scans and
// scans slowing down under Wi-Fi backpressure are represented accurately.
static void control_pps_sample(void) {
	scan_state_t* scan = scan_get();
	const uint64_t now = (uint64_t)esp_timer_get_time();
	const uint32_t total = scan->tx_stat_total;

	if (s_phase != ScanPhase_SCAN_PHASE_RUNNING) {
		s_pps_last_us = now;
		s_pps_last_total = total;
		s_pps_current = 0;
		return;
	}

	if (s_pps_last_us == 0) {
		s_pps_last_us = now;
		s_pps_last_total = total;
		s_pps_current = 0;
		return;
	}

	const uint64_t elapsed = now - s_pps_last_us;

	if (elapsed >= 250000ULL) {
		const uint32_t delta = total - s_pps_last_total;
		s_pps_current = (uint32_t)(((uint64_t)delta * 1000000ULL) / elapsed);
		s_pps_last_us = now;
		s_pps_last_total = total;
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_log_drops(void) {
	const uint64_t dropped = control_host_queue_dropped_reset();

	if (dropped != 0)
		ESP_LOGW(LOG_TAG, "Dropped %llu scan results", (unsigned long long)dropped);

	const uint64_t rx_dropped = control_rx_dropped_reset();

	if (rx_dropped != 0)
		ESP_LOGW(LOG_TAG, "Dropped %llu control messages", (unsigned long long)rx_dropped);
}


/*
 * Envelope transmit
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static bool control_tx_envelope(void) {
	if (!comms_is_open())
		return false;

	size_t size = 0;

	if (!protocol_encode_envelope(&s_tx_env, s_tx_buffer, sizeof(s_tx_buffer), &size)) {
		ESP_LOGE(LOG_TAG, "Unable to encode an envelope");
		return false;
	}

	if (!comms_msg_tx(s_tx_buffer, size)) {
		ESP_LOGW(LOG_TAG, "Unable to send a %u byte message", (unsigned)size);
		return false;
	}

	return true;
}

static bool control_tx_error(uint32_t request_id, ErrorType error) {
	memset(&s_tx_env, 0, sizeof(s_tx_env)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	s_tx_env.protocol_version = PROTOCOL_VERSION;
	s_tx_env.request_id = request_id;
	s_tx_env.which_payload = Envelope_error_response_tag;
	s_tx_env.payload.error_response = error;

	return control_tx_envelope();
}

static void control_fill_scan_response(
	ScanResponse* response,
	ScanPhase phase,
	bool final_batch,
	ScanRouteType route,
	ScanProtoType proto
) {
	scan_state_t* scan = scan_get();

	memset(response, 0, sizeof(*response)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

	response->scan_route_type = route;
	response->scan_proto_type = proto;
	// ScanResponse.throttler_rate is the measured current rate, not the
	// requested ScanRequest.throttler_rate target.

	// Single aligned loads: the counters still wrap at 32 bits, the message does not
	response->tx_stat_total = scan->tx_stat_total;
	response->tx_stat_failure = scan->tx_stat_failure;
	response->rx_stat_total = scan->rx_stat_total;
	response->rx_stat_captured = scan->rx_stat_captured;
	response->rx_stat_forwarded = scan->rx_stat_forwarded;
	response->rx_stat_discarded = scan->rx_stat_discarded;
	response->rx_stat_failures = scan->rx_stat_failures;

	response->phase = phase;
	response->final_batch = final_batch;
	response->throttler_rate = phase == ScanPhase_SCAN_PHASE_RUNNING ? s_pps_current : 0;
}

static bool control_tx_report(uint32_t request_id, ScanPhase phase, bool final_batch) {
	memset(&s_tx_env, 0, sizeof(s_tx_env)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	s_tx_env.protocol_version = PROTOCOL_VERSION;
	s_tx_env.request_id = request_id;
	s_tx_env.which_payload = Envelope_scan_response_tag;

	ScanResponse* response = &s_tx_env.payload.scan_response;

	control_fill_scan_response(response, phase, final_batch, s_scan_route, s_scan_proto);

	const size_t entries = control_host_queue_peek(response->host_entries, CONTROL_HOST_ENTRIES);

	response->host_entries_count = (pb_size_t)entries;

	if (!control_tx_envelope())
		return false; // The entries stay queued for the next attempt

	control_host_queue_commit(entries);

	return true;
}

// Flushes what is queued in DONE batches, then sends the marker that ends the
// scan. Both the intermediate batches and the final marker echo request_id.
static bool control_tx_final(uint32_t request_id) {
	for (size_t batch = 0; batch < CONTROL_DRAIN_BATCHES && control_host_queue_len() > 0; batch++) {
		if (!control_tx_report(request_id, ScanPhase_SCAN_PHASE_DONE, false))
			return false; // A failed send leaves the entries queued; do not spin on it
	}

	return control_tx_report(request_id, ScanPhase_SCAN_PHASE_DONE, true);
}

static void control_defer_final_delivery(uint32_t request_id) {
	s_scan_request_id = request_id;
	s_link_wait_final = true;
	s_phase = ScanPhase_SCAN_PHASE_IDLE;
	s_scan_deadline_us = 0;
	s_pps_current = 0;
	scanner_set_throttler_rate(0);
	status_curr_set(CTRL_STATUS_SYS_CONN_FAIL);
	ESP_LOGW(
		LOG_TAG,
		"Control link unavailable, holding %u scan results until reconnect",
		(unsigned)control_host_queue_len()
	);
}


/*
 * Config requests
 */

static int control_hex_nibble(char digit) {
	if (digit >= '0' && digit <= '9')
		return digit - '0';
	if (digit >= 'a' && digit <= 'f')
		return digit - 'a' + 10;
	if (digit >= 'A' && digit <= 'F')
		return digit - 'A' + 10;

	return -1;
}

// Accepts upper and lower case hex and produces the canonical lower case form.
static bool control_psk_normalize(const char* text, char out[CONTROL_PSK_HEX_LEN + 1]) {
	static const char hex_digits[] = "0123456789abcdef";

	for (size_t idx = 0; idx < CONTROL_PSK_HEX_LEN; idx++) {
		const int nibble = control_hex_nibble(text[idx]);

		if (nibble < 0)
			return false;

		out[idx] = hex_digits[nibble];
	}

	if (text[CONTROL_PSK_HEX_LEN] != '\0')
		return false;

	out[CONTROL_PSK_HEX_LEN] = '\0';

	return true;
}

static bool control_port_is_valid(const char* text) {
	if (text == NULL || text[0] == '\0')
		return false;

	unsigned long port = 0;

	for (const char* cursor = text; *cursor != '\0'; cursor++) {
		if (*cursor < '0' || *cursor > '9')
			return false;

		port = (port * 10) + (unsigned long)(*cursor - '0');

		if (port > 65535)
			return false;
	}

	return port >= 1;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static bool control_config_collect(
	const ConfigRequest* request,
	control_config_field_t fields[CONTROL_CONFIG_FIELDS_MAX],
	size_t* out_count,
	char key_hex[CONTROL_PSK_HEX_LEN + 1]
) {
	size_t count = 0;

	if (request->has_wifi_sta_ssid)
		fields[count++] = (control_config_field_t){.key = CFG_KV_LIST_HOST_WIFI_SSID, .value = request->wifi_sta_ssid};
	if (request->has_wifi_sta_pass)
		fields[count++] = (control_config_field_t){.key = CFG_KV_LIST_HOST_WIFI_PASS, .value = request->wifi_sta_pass};
	if (request->has_comms_host_addr)
		fields[count++] = (control_config_field_t){.key = CFG_KV_LIST_COMMS_HOST_ADDR, .value = request->comms_host_addr};
	if (request->has_comms_host_port)
		fields[count++] = (control_config_field_t){.key = CFG_KV_LIST_COMMS_HOST_PORT, .value = request->comms_host_port};

	if (request->has_comms_host_key) {
		if (!control_psk_normalize(request->comms_host_key, key_hex)) {
			ESP_LOGE(
				LOG_TAG,
				"Config refused: comms_host_key is not %u hex characters",
				(unsigned)CONTROL_PSK_HEX_LEN
			);
			return false;
		}

		fields[count++] = (control_config_field_t){.key = CFG_KV_LIST_COMMS_HOST_KEY, .value = key_hex};
	}

	*out_count = count;

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static bool control_config_apply(const ConfigRequest* request) {
	control_config_field_t fields[CONTROL_CONFIG_FIELDS_MAX];
	char key_hex[CONTROL_PSK_HEX_LEN + 1];
	size_t field_count = 0;

	if (!control_config_collect(request, fields, &field_count, key_hex))
		return false;

	// Validate every requested field before the first NVS access.
	for (size_t idx = 0; idx < field_count; idx++) {
		if (!configs_str_validate(fields[idx].key, fields[idx].value)) {
			ESP_LOGE(
				LOG_TAG,
				"Config refused: invalid value for %s",
				configs_kv_name(fields[idx].key)
			);
			return false;
		}
	}

	if (request->has_comms_host_port && !control_port_is_valid(request->comms_host_port)) {
		ESP_LOGE(
			LOG_TAG,
			"Config refused: \"%s\" is not a port",
			request->comms_host_port
		);
		return false;
	}

	if (field_count == 0)
		return true;

	char* previous[CONTROL_CONFIG_FIELDS_MAX] = {0};

	// The ctrl-config API only has one active database at a time: read the old
	// values, close, write the backup database, close, then write the new ones.
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	if (configs_db_status(db) != CFG_DB_STATUS_OPEN) {
		ESP_LOGE(LOG_TAG, "Unable to open the configuration database");
		configs_db_close(db);
		return false;
	}

	for (size_t idx = 0; idx < field_count; idx++)
		previous[idx] = configs_str_get(fields[idx].key);

	configs_db_close(db);

	// Best effort: keep the previous values in espscan-bak before overwriting
	// them. A missing value (or a failed backup) does not block the update.
	db = configs_db_open(CFG_DB_LIST_ESPSCAN_BAK);

	if (configs_db_status(db) == CFG_DB_STATUS_OPEN) {
		for (size_t idx = 0; idx < field_count; idx++) {
			if (previous[idx] == NULL)
				continue;

			if (!configs_str_set(fields[idx].key, previous[idx]))
				ESP_LOGW(LOG_TAG, "Unable to back up %s", configs_kv_name(fields[idx].key));
		}
	}
	else {
		ESP_LOGW(LOG_TAG, "Unable to open the configuration backup database");
	}

	configs_db_close(db);

	bool is_stored = true;

	db = configs_db_open(CFG_DB_LIST_ESPSCAN);

	if (configs_db_status(db) != CFG_DB_STATUS_OPEN) {
		ESP_LOGE(LOG_TAG, "Unable to reopen the configuration database");
		is_stored = false;
	}
	else {
		for (size_t idx = 0; idx < field_count; idx++) {
			if (!configs_str_set(fields[idx].key, fields[idx].value)) {
				ESP_LOGE(LOG_TAG, "Unable to store %s", configs_kv_name(fields[idx].key));
				is_stored = false;
			}
		}
	}

	configs_db_close(db);

	for (size_t idx = 0; idx < field_count; idx++)
		configs_free(previous[idx]);

	return is_stored;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_handle_config_request(const ConfigRequest* request, uint32_t request_id) {
	const bool is_stored = control_config_apply(request);

	if (is_stored)
		ESP_LOGI(LOG_TAG, "Config stored, it applies on the next boot");
	else
		ESP_LOGE(LOG_TAG, "Config request %u could not be stored", (unsigned)request_id);

	memset(&s_tx_env, 0, sizeof(s_tx_env)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	s_tx_env.protocol_version = PROTOCOL_VERSION;
	s_tx_env.request_id = request_id;
	s_tx_env.which_payload = Envelope_config_response_tag;
	s_tx_env.payload.config_response.success = is_stored;

	control_tx_envelope();
}


/*
 * Scan requests
 */

static ErrorType control_parse_ranges(const ScanRequest* request) {
	if (request->address_range_count == 0 || request->address_range_count > CONTROL_ADDRESS_RANGES)
		return ErrorType_ERROR_SCAN_INVALID_REQUEST;

	if (request->port_range_count == 0 || request->port_range_count > CONTROL_PORT_RANGES)
		return ErrorType_ERROR_SCAN_INVALID_REQUEST;

	for (size_t idx = 0; idx < request->address_range_count; idx++) {
		const ValueRange* range = &request->address_range[idx];

		// Contract: 4 bytes per IPv4 bound, big-endian, inclusive
		if (range->first.size != sizeof(uint32_t) || range->last.size != sizeof(uint32_t))
			return ErrorType_ERROR_SCAN_INVALID_REQUEST;

		s_address_specs[idx].first = crypto_rd32be(range->first.bytes);
		s_address_specs[idx].last = crypto_rd32be(range->last.bytes);

		if (s_address_specs[idx].first > s_address_specs[idx].last)
			return ErrorType_ERROR_SCAN_INVALID_REQUEST;
	}

	for (size_t idx = 0; idx < request->port_range_count; idx++) {
		const ValueRange* range = &request->port_range[idx];

		// Contract: 2 bytes per port bound, big-endian, inclusive
		if (range->first.size != sizeof(uint16_t) || range->last.size != sizeof(uint16_t))
			return ErrorType_ERROR_SCAN_INVALID_REQUEST;

		s_port_specs[idx].first = crypto_rd16be(range->first.bytes);
		s_port_specs[idx].last = crypto_rd16be(range->last.bytes);

		if (s_port_specs[idx].first > s_port_specs[idx].last)
			return ErrorType_ERROR_SCAN_INVALID_REQUEST;
	}

	return ErrorType_ERROR_NONE;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static ErrorType control_apply_scan(const ScanRequest* request) {
	if (request->scan_route_type != ScanRouteType_SCAN_ROUTE_IPV4)
		return ErrorType_ERROR_SCAN_UNSUPPORTED_ROUTE;

	if (request->scan_proto_type != ScanProtoType_SCAN_TCP_SCAN)
		return ErrorType_ERROR_SCAN_UNSUPPORTED_PROTO;

	// Validation first: a malformed request is invalid whether or not a scan is
	// already running
	const ErrorType range_error = control_parse_ranges(request);

	if (range_error != ErrorType_ERROR_NONE) {
		ESP_LOGE(LOG_TAG, "Rejecting malformed ranges");
		return range_error;
	}

	if (scan_running() || s_link_wait_final)
		return ErrorType_ERROR_SCAN_BUSY;

	scan_state_t* scan = scan_get();

	port_range_free(&scan->port_range);
	ipv4range_free(&scan->ip_range.v4);

	if (!port_range_init(&scan->port_range, s_port_specs, request->port_range_count)) {
		ESP_LOGE(LOG_TAG, "Unable to build the port ranges");
		return ErrorType_ERROR_OUT_OF_MEMORY;
	}

	if (!ipv4range_init(&scan->ip_range.v4, s_address_specs, request->address_range_count)) {
		ESP_LOGE(LOG_TAG, "Unable to build the address ranges");
		port_range_free(&scan->port_range);
		return ErrorType_ERROR_SCAN_TOO_MANY_RANGES;
	}

	scanner_set_throttler_rate(request->throttler_rate);
	if (!scanner_start()) {
		ESP_LOGE(LOG_TAG, "The scan engine refused to start");
		scanner_stop();
		scanner_set_throttler_rate(0);
		return ErrorType_ERROR_SCAN_INTERNAL;
	}

	return ErrorType_ERROR_NONE;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_handle_scan_request(const ScanRequest* request, uint32_t request_id) {
	const ErrorType error = control_apply_scan(request);

	if (error != ErrorType_ERROR_NONE) {
		ESP_LOGE(LOG_TAG, "Rejecting scan request %u, error %d", (unsigned)request_id, (int)error);
		control_tx_error(request_id, error);
		return;
	}

	s_scan_route = ScanRouteType_SCAN_ROUTE_IPV4;
	s_scan_proto = ScanProtoType_SCAN_TCP_SCAN;
	s_phase = ScanPhase_SCAN_PHASE_RUNNING;
	status_curr_set(CTRL_STATUS_SCAN_ONGOING);
	s_scan_request_id = request_id;
	s_rx_drain_deadline_us = 0;
	s_pps_last_us = 0;
	s_pps_last_total = 0;
	s_pps_current = 0;
	s_last_status_us = (uint64_t)esp_timer_get_time();
	s_scan_deadline_us = request->duration_ms != 0
							 ? s_last_status_us + ((uint64_t)request->duration_ms * 1000ULL)
							 : 0;

	ESP_LOGI(
		LOG_TAG,
		"Scan %u started: %u address ranges, %u port ranges, duration %u ms",
		(unsigned)request_id,
		(unsigned)request->address_range_count,
		(unsigned)request->port_range_count,
		(unsigned)request->duration_ms
	);

	control_tx_report(request_id, s_phase, false);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_handle_scan_stop(const ScanCancel* stop, uint32_t request_id) {
	// scan_running() alone would miss the RX worker when the TX worker has
	// already finished a scan naturally.
	if (scan_running() || s_phase == ScanPhase_SCAN_PHASE_RUNNING || s_phase == ScanPhase_SCAN_PHASE_STOPPING) {
		s_phase = ScanPhase_SCAN_PHASE_STOPPING;
		scanner_stop();
	}

	s_scan_deadline_us = 0;
	s_rx_drain_deadline_us = 0;

	if (stop->drain) {
		if (!control_tx_final(request_id)) {
			control_defer_final_delivery(request_id);
			ESP_LOGI(LOG_TAG, "Scan stopped by request %u, waiting for control reconnect", (unsigned)request_id);
			return;
		}
	}
	else {
		// The host asked for no drain: queued results may be discarded
		control_host_queue_clear();
		if (!control_tx_report(request_id, ScanPhase_SCAN_PHASE_DONE, true)) {
			control_defer_final_delivery(request_id);
			ESP_LOGI(LOG_TAG, "Scan stopped by request %u, waiting for control reconnect", (unsigned)request_id);
			return;
		}
	}

	s_phase = ScanPhase_SCAN_PHASE_IDLE;
	status_curr_set(CTRL_STATUS_SYS_IDLE);
	s_scan_request_id = 0;
	scanner_set_throttler_rate(0);
	s_pps_current = 0;
	s_link_wait_final = false;

	ESP_LOGI(LOG_TAG, "Scan stopped by request %u", (unsigned)request_id);
}


/*
 * Envelope dispatch
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_handle_envelope(const Envelope* envelope) {
	if (envelope->protocol_version != PROTOCOL_VERSION) {
		ESP_LOGW(
			LOG_TAG,
			"Unsupported protocol version %u, expected %u",
			(unsigned)envelope->protocol_version,
			(unsigned)PROTOCOL_VERSION
		);
		control_tx_error(envelope->request_id, ErrorType_ERROR_INVALID_VERSION);
		return;
	}

	switch (envelope->which_payload) {
		case Envelope_scan_request_tag:
			control_handle_scan_request(&envelope->payload.scan_request, envelope->request_id);
			break;

		case Envelope_scan_stop_tag:
			control_handle_scan_stop(&envelope->payload.scan_stop, envelope->request_id);
			break;

		case Envelope_config_request_tag:
			control_handle_config_request(&envelope->payload.config_request, envelope->request_id);
			break;

		case Envelope_scan_response_tag:
		case Envelope_config_response_tag:
		case Envelope_error_response_tag:
			ESP_LOGW(LOG_TAG, "Ignoring a host side response");
			break;

		default:
			ESP_LOGW(LOG_TAG, "Ignoring payload %u", (unsigned)envelope->which_payload);
			break;
	}
}


/*
 * Periodic side
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_finish_scan(void) {
	const uint32_t request_id = s_scan_request_id;

	s_scan_deadline_us = 0;
	s_rx_drain_deadline_us = 0;

	// scanner_stop() also reaps the RX worker when the TX worker has already
	// finished, so scan_running() is not a sufficient guard here.
	scanner_stop();

	if (!control_tx_final(request_id)) {
		control_defer_final_delivery(request_id);
		ESP_LOGI(LOG_TAG, "Scan %u finished, waiting for control reconnect", (unsigned)request_id);
		return;
	}

	s_phase = ScanPhase_SCAN_PHASE_IDLE;
	status_curr_set(CTRL_STATUS_SYS_IDLE);
	s_scan_request_id = 0;
	scanner_set_throttler_rate(0);
	s_pps_current = 0;
	s_link_wait_final = false;

	ESP_LOGI(LOG_TAG, "Scan %u finished", (unsigned)request_id);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_reset_for_link_loss(void) {
	if (scan_running() || s_phase == ScanPhase_SCAN_PHASE_RUNNING || s_phase == ScanPhase_SCAN_PHASE_STOPPING) {
		s_phase = ScanPhase_SCAN_PHASE_STOPPING;
		scanner_stop();
	}

	control_host_queue_clear();

	s_phase = ScanPhase_SCAN_PHASE_IDLE;
	status_curr_set(CTRL_STATUS_SYS_IDLE);
	s_scan_route = ScanRouteType_SCAN_ROUTE_IPV4;
	s_scan_proto = ScanProtoType_SCAN_TCP_SCAN;
	s_scan_request_id = 0;
	scanner_set_throttler_rate(0);
	s_scan_deadline_us = 0;
	s_rx_drain_deadline_us = 0;
	s_last_status_us = 0;
	s_link_open = false;
	s_link_wait_final = false;
	s_pps_current = 0;

	// Messages queued by the old session must not be applied to the next one
	if (s_rx_queue != NULL)
		xQueueReset(s_rx_queue);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_poll_link(void) {
	const bool is_open = comms_is_open();

	if (is_open == s_link_open)
		return;

	if (is_open) {
		// Announce the current state promptly on a fresh session
		s_link_open = true;
		s_last_status_us = 0;

		if (s_link_wait_final) {
			const uint32_t request_id = s_scan_request_id;
			s_link_wait_final = false;

			if (control_tx_final(request_id)) {
				s_scan_request_id = 0;
				status_curr_set(CTRL_STATUS_SYS_IDLE);
				ESP_LOGI(LOG_TAG, "Control channel open, delivered pending scan results");
			}
			else {
				s_link_wait_final = true;
				status_curr_set(CTRL_STATUS_SYS_CONN_FAIL);
				ESP_LOGW(LOG_TAG, "Control channel open, pending scan results still undelivered");
			}
		}
		else if (s_phase == ScanPhase_SCAN_PHASE_RUNNING || s_phase == ScanPhase_SCAN_PHASE_STOPPING) {
			status_curr_set(CTRL_STATUS_SCAN_ONGOING);
			ESP_LOGI(LOG_TAG, "Control channel open, resuming scan");
		}
		else {
			status_curr_set(CTRL_STATUS_SYS_IDLE);
			ESP_LOGI(LOG_TAG, "Control channel open");
		}
	}
	else {
		s_link_open = false;

		if (
			s_phase == ScanPhase_SCAN_PHASE_RUNNING ||
			s_phase == ScanPhase_SCAN_PHASE_STOPPING ||
			s_link_wait_final ||
			control_host_queue_len() > 0
		) {
			status_curr_set(CTRL_STATUS_SYS_CONN_FAIL);
			ESP_LOGW(LOG_TAG, "Control channel closed, waiting for reconnect to resume scan");
			// Requests from the closed session must not be applied to the next one.
			if (s_rx_queue != NULL)
				xQueueReset(s_rx_queue);
		}
		else {
			ESP_LOGW(LOG_TAG, "Control channel closed, resetting scan state");
			control_reset_for_link_loss();
		}
	}
}

static void control_drain_host_entries(uint64_t now) {
	if (!s_link_open || control_host_queue_len() == 0)
		return;

	s_last_status_us = now;

	for (size_t batch = 0; batch < CONTROL_DRAIN_BATCHES; batch++) {
		if (control_host_queue_len() == 0)
			break;

		if (!control_tx_report(0, s_phase, false))
			break; // Entries stay queued for the next tick
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_tick(void) {
	uint64_t now = (uint64_t)esp_timer_get_time();
	control_pps_sample();

	if (s_phase == ScanPhase_SCAN_PHASE_RUNNING && s_scan_deadline_us != 0 && now >= s_scan_deadline_us) {
		ESP_LOGI(LOG_TAG, "Scan %u reached its deadline", (unsigned)s_scan_request_id);

		s_phase = ScanPhase_SCAN_PHASE_STOPPING;
		s_scan_deadline_us = 0;

		if (scan_running())
			scanner_stop();
	}

	if (s_phase == ScanPhase_SCAN_PHASE_RUNNING || s_phase == ScanPhase_SCAN_PHASE_STOPPING) {
		if (!scanner_tx_running() && scanner_rx_running() && s_rx_drain_deadline_us == 0) {
			s_rx_drain_deadline_us = now + ((uint64_t)CONTROL_RX_DRAIN_GRACE_MS * 1000ULL);
			ESP_LOGI(
				LOG_TAG,
				"TX finished, waiting %u ms for late scan responses",
				(unsigned)CONTROL_RX_DRAIN_GRACE_MS
			);
		}

		if (!scanner_rx_running()) {
			s_rx_drain_deadline_us = 0;
			control_finish_scan();
			return;
		}

		if (!scanner_tx_running() && s_rx_drain_deadline_us != 0 && now >= s_rx_drain_deadline_us) {
			s_rx_drain_deadline_us = 0;
			control_finish_scan();
			return;
		}
	}

	now = (uint64_t)esp_timer_get_time();
	control_drain_host_entries(now);

	const uint64_t after = (uint64_t)esp_timer_get_time();

	if (s_link_open && after - s_last_status_us >= ((uint64_t)CONTROL_STATUS_PERIOD_MS * 1000ULL)) {
		s_last_status_us = after;
		control_tx_report(0, s_phase, false);
	}
}


/*
 * Envelope receive
 */

static void control_rx_callback(const void* msg_data, size_t msg_size) {
	if (s_rx_queue == NULL)
		return;

	bool is_queued = false;

	if (msg_data != NULL && msg_size > 0 && msg_size <= PROTOCOL_MESSAGE_MAX_SIZE) {
		s_rx_staging.size = msg_size;
		memcpy(s_rx_staging.data, msg_data, msg_size); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

		// Never waits for room: a full queue drops this message instead.
		is_queued = xQueueSend(s_rx_queue, &s_rx_staging, 0) == pdTRUE;
	}

	if (!is_queued)
		control_rx_dropped_inc();

	// Wake even after a drop so the task can drain and report it promptly
	control_wake();
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_drain_rx_messages(void) {
	for (size_t processed = 0; processed < CONTROL_RX_BATCH; processed++) {
		control_poll_link();

		if (!s_link_open)
			return;

		if (xQueueReceive(s_rx_queue, &s_rx_msg, 0) != pdTRUE)
			return;

		if (!protocol_decode_envelope(s_rx_msg.data, s_rx_msg.size, &s_rx_env)) {
			ESP_LOGW(LOG_TAG, "Unable to decode an envelope");
			continue;
		}

		control_handle_envelope(&s_rx_env);

		if (s_task_stop)
			return;
	}
}

static void control_service(void) {
	control_poll_link();

	if (!s_link_open) {
		// Preserve an active scan / pending result batch across a reconnect.
		// Only idle leftover state is discarded.
		if (!s_link_wait_final && s_phase == ScanPhase_SCAN_PHASE_IDLE && control_host_queue_len() == 0) {
			control_host_queue_clear();

			if (s_rx_queue != NULL)
				xQueueReset(s_rx_queue);
		}
	}

	control_log_drops();
	control_tick();

	control_drain_rx_messages();
}


/*
 * Task lifecycle
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_task_cleanup(void) {
	// Stop any running scan before the channel goes away. scanner_stop() may
	// block for up to about two seconds; that is fine on this task.
	if (scan_running() || s_phase == ScanPhase_SCAN_PHASE_RUNNING || s_phase == ScanPhase_SCAN_PHASE_STOPPING) {
		s_phase = ScanPhase_SCAN_PHASE_STOPPING;
		scanner_stop();
	}

	s_phase = ScanPhase_SCAN_PHASE_IDLE;
	status_curr_set(CTRL_STATUS_SYS_IDLE);
	s_scan_route = ScanRouteType_SCAN_ROUTE_IPV4;
	s_scan_proto = ScanProtoType_SCAN_TCP_SCAN;
	s_scan_request_id = 0;
	scanner_set_throttler_rate(0);
	s_scan_deadline_us = 0;
	s_rx_drain_deadline_us = 0;
	s_last_status_us = 0;
	s_link_open = false;
	s_link_wait_final = false;

	control_host_queue_clear();
	control_log_drops();

	comms_msg_rx_cb(NULL);
	comms_close();

	if (s_rx_queue != NULL) {
		vQueueDelete(s_rx_queue);
		s_rx_queue = NULL;
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void control_task(void* task_param) {
	_SCN_UNUSED(task_param);

	ESP_LOGI(LOG_TAG, "Control loop task started");

	while (!s_task_stop) {
		// A notification wakes us for received messages and host entries; the
		// timeout doubles as the periodic tick.
		xSemaphoreTake(s_wake_sem, pdMS_TO_TICKS(CONTROL_TICK_MS));

		if (s_task_stop)
			break;

		control_service();
	}

	control_task_cleanup();

	s_task_alive = false;

	ESP_LOGI(LOG_TAG, "Control loop task stopped");

	xSemaphoreGive(s_exit_sem);
	vTaskDelete(NULL);
}


/*
 * Public API
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool control_loop_start(const comms_channel_config_t* config) {
	if (config == NULL) {
		ESP_LOGE(LOG_TAG, "Invalid control loop configuration");
		return false;
	}

	if (!control_sync_init())
		return false;

	if (xSemaphoreTake(s_lifecycle_mutex, portMAX_DELAY) != pdTRUE)
		return false;

	if (s_task_alive) {
		xSemaphoreGive(s_lifecycle_mutex);
		return true;
	}

	s_task = NULL;
	s_task_stop = false;

	// Drop wakeups left over from an earlier run and a stale exit signal.
	(void)xSemaphoreTake(s_wake_sem, 0);
	(void)xSemaphoreTake(s_exit_sem, 0);

	control_reset_state();

	s_rx_queue = xQueueCreate(CONTROL_RX_QUEUE_LEN, sizeof(control_rx_message_t));

	if (s_rx_queue == NULL) {
		ESP_LOGE(LOG_TAG, "No memory for the control message queue");
		xSemaphoreGive(s_lifecycle_mutex);
		return false;
	}

	// Registered before opening: the host usually speaks first.
	comms_msg_rx_cb(control_rx_callback);

	if (!comms_open(config)) {
		ESP_LOGE(LOG_TAG, "Unable to open the control channel");
		comms_msg_rx_cb(NULL);
		comms_close();
		vQueueDelete(s_rx_queue);
		s_rx_queue = NULL;
		control_reset_state();
		xSemaphoreGive(s_lifecycle_mutex);
		return false;
	}

	s_task_alive = true;

	const BaseType_t task_created = xTaskCreate(
		control_task,
		"control_loop",
		CONTROL_TASK_STACK,
		NULL,
		CONTROL_TASK_PRIO,
		&s_task
	);

	if (task_created != pdPASS) {
		ESP_LOGE(LOG_TAG, "No memory for the control loop task");
		s_task_alive = false;
		s_task = NULL;
		comms_msg_rx_cb(NULL);
		comms_close();
		vQueueDelete(s_rx_queue);
		s_rx_queue = NULL;
		control_reset_state();
		xSemaphoreGive(s_lifecycle_mutex);
		return false;
	}

	ESP_LOGI(
		LOG_TAG,
		"Control loop ready on %s:%u",
		config->host_addr != NULL ? config->host_addr : "(null)",
		(unsigned)config->host_port
	);

	xSemaphoreGive(s_lifecycle_mutex);

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
void control_loop_stop(void) {
	if (!control_sync_init())
		return;

	if (xSemaphoreTake(s_lifecycle_mutex, portMAX_DELAY) != pdTRUE)
		return;

	TaskHandle_t task = s_task;

	if (task == NULL && !s_task_alive && s_rx_queue == NULL) {
		s_task_stop = false;
		xSemaphoreGive(s_lifecycle_mutex);
		return;
	}

	s_task_stop = true;
	control_wake();

	if (task != NULL && task == xTaskGetCurrentTaskHandle()) {
		// The control task cannot join itself; its exit path owns the cleanup.
		xSemaphoreGive(s_lifecycle_mutex);
		return;
	}

	if (task != NULL) {
		if (xSemaphoreTake(s_exit_sem, pdMS_TO_TICKS(CONTROL_STOP_TIMEOUT_MS)) != pdTRUE) {
			ESP_LOGE(
				LOG_TAG,
				"Control loop task did not stop within %u ms",
				(unsigned)CONTROL_STOP_TIMEOUT_MS
			);
			xSemaphoreGive(s_lifecycle_mutex);
			return;
		}
	}
	else {
		// No task is left to own the channel; clean up directly.
		comms_msg_rx_cb(NULL);
		comms_close();

		if (s_rx_queue != NULL) {
			vQueueDelete(s_rx_queue);
			s_rx_queue = NULL;
		}
	}

	s_task = NULL;
	s_task_alive = false;
	s_task_stop = false;

	control_reset_state();

	xSemaphoreGive(s_lifecycle_mutex);
}

bool control_loop_running(void) {
	return s_task_alive;
}

void control_loop_tx_host_entry(const HostEntry* host_entry) {
	if (host_entry == NULL || !s_task_alive)
		return;

	control_host_queue_push(host_entry);
	control_wake();
}

bool control_loop_scan_allowed(void) {
	return s_link_open && control_host_queue_len() < ((CONTROL_HOST_QUEUE_LEN * 3u) / 4u);
}
