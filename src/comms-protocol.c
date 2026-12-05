#include "comms-protocol.h"

#include "crypto-xchacha20-poly1305.h"
#include "ctrl-ipv4range.h"
#include "ctrl-portrange.h"
#include "main-scan.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <esp_err.h>
#include <esp_log.h>
#include <esp_timer.h>
#include <nvs.h>
#include <pb_decode.h>
#include <pb_encode.h>

#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

/*
 * Control protocol implementation.
 *
 * Requests are handled in the channel task, so a ScanRequest is answered
 * without a hand-off; the periodic side (host entries, heartbeat, scan
 * deadline) runs in the protocol task. Both serialise on s_lock, while scan
 * results arrive from the scan RX worker through their own spinlock: a busy
 * network must never wait on the host.
 */

#define PROTOCOL_TASK_STACK       6144 // NVS writes and the decode path run on this stack
#define PROTOCOL_TASK_PRIO        3
#define PROTOCOL_TICK_MS          250
#define PROTOCOL_STATUS_PERIOD_MS 1000 // Heartbeat while there is nothing else to send
#define PROTOCOL_LOCK_TIMEOUT_MS  3000 // Above the 2 s the scan engine can take to stop

#define PROTOCOL_HOST_QUEUE_LEN 64
#define PROTOCOL_DRAIN_BATCHES  16 // Bounds the drain loop when results keep coming

#define PROTOCOL_DIR_DEVICE 1
#define PROTOCOL_DIR_HOST   2

#define PROTOCOL_NVS_NAMESPACE "espscan"
#define PROTOCOL_NVS_KEY_CURR  "comms_key_curr"
#define PROTOCOL_NVS_KEY_NEXT  "comms_key_next"

#define PROTOCOL_ADDRESS_RANGES (sizeof(((ScanRequest*)0)->address_range) / sizeof(ValueRange))
#define PROTOCOL_PORT_RANGES    (sizeof(((ScanRequest*)0)->port_range) / sizeof(ValueRange))
#define PROTOCOL_HOST_ENTRIES   (sizeof(((ScanResponse*)0)->host_entries) / sizeof(HostEntry))


static SemaphoreHandle_t s_lock;
static TaskHandle_t s_task;
static volatile bool s_task_alive;
static volatile bool s_ready;

static uint8_t s_key_curr[PROTOCOL_KEY_SIZE];
static uint8_t s_key_next[PROTOCOL_KEY_SIZE];
static bool s_has_key_next;

static uint8_t s_session_local[COMMS_CHANNEL_SESSION_SIZE];
static uint8_t s_session_peer[COMMS_CHANNEL_SESSION_SIZE];
static bool s_has_session;
static uint32_t s_tx_counter;
static uint32_t s_rx_counter;

// Static: an Envelope is ~7 KiB, it must not live on a task stack
static Envelope s_tx_env;
static Envelope s_rx_env;
static uint8_t s_tx_frame[PROTOCOL_FRAME_MAX];

// Filled by one request at a time, under s_lock
static ipv4range_spec_t s_address_specs[PROTOCOL_ADDRESS_RANGES];
static port_range_spec_t s_port_specs[PROTOCOL_PORT_RANGES];

static HostEntry s_host_queue[PROTOCOL_HOST_QUEUE_LEN];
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


/*
 * Helpers
 */

static uint16_t protocol_be16(const uint8_t* bytes) {
	return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static uint32_t protocol_be32(const uint8_t* bytes) {
	return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) | ((uint32_t)bytes[2] << 8) | bytes[3];
}

static void protocol_put_be32(uint8_t* bytes, uint32_t value) {
	bytes[0] = (uint8_t)(value >> 24);
	bytes[1] = (uint8_t)(value >> 16);
	bytes[2] = (uint8_t)(value >> 8);
	bytes[3] = (uint8_t)value;
}

static bool protocol_key_is_set(const uint8_t key[PROTOCOL_KEY_SIZE]) {
	for (size_t idx = 0; idx < PROTOCOL_KEY_SIZE; idx++) {
		if (key[idx] != 0)
			return true;
	}

	return false;
}


/*
 * Scan results queue
 */

static size_t protocol_host_queue_len(void) {
	size_t count;

	portENTER_CRITICAL(&s_host_queue_lock);
	count = s_host_queue_count;
	portEXIT_CRITICAL(&s_host_queue_lock);

	return count;
}

static void protocol_host_queue_push(const HostEntry* host_entry) {
	portENTER_CRITICAL(&s_host_queue_lock);

	if (s_host_queue_count == PROTOCOL_HOST_QUEUE_LEN) {
		s_host_queue_dropped++;
	}
	else {
		s_host_queue[s_host_queue_tail] = *host_entry;
		s_host_queue_tail = (s_host_queue_tail + 1) % PROTOCOL_HOST_QUEUE_LEN;
		s_host_queue_count++;
	}

	portEXIT_CRITICAL(&s_host_queue_lock);
}

// Copies without removing: entries only leave the queue once the response that
// carries them is on the wire.
static size_t protocol_host_queue_peek(HostEntry* host_entries, size_t max_count) {
	size_t count = 0;

	portENTER_CRITICAL(&s_host_queue_lock);

	for (size_t idx = 0; idx < max_count && idx < s_host_queue_count; idx++) {
		host_entries[count] = s_host_queue[(s_host_queue_head + idx) % PROTOCOL_HOST_QUEUE_LEN];
		count++;
	}

	portEXIT_CRITICAL(&s_host_queue_lock);

	return count;
}

static void protocol_host_queue_commit(size_t count) {
	portENTER_CRITICAL(&s_host_queue_lock);

	if (count > s_host_queue_count)
		count = s_host_queue_count;

	s_host_queue_head = (s_host_queue_head + count) % PROTOCOL_HOST_QUEUE_LEN;
	s_host_queue_count -= count;

	portEXIT_CRITICAL(&s_host_queue_lock);
}

// Reports and clears the drop counter, which is only ever logged
static uint64_t protocol_host_queue_dropped_reset(void) {
	uint64_t dropped;

	portENTER_CRITICAL(&s_host_queue_lock);
	dropped = s_host_queue_dropped;
	s_host_queue_dropped = 0;
	portEXIT_CRITICAL(&s_host_queue_lock);

	return dropped;
}


/*
 * Session and nonce
 */

static bool protocol_session_sync(void) {
	uint8_t local_session_id[COMMS_CHANNEL_SESSION_SIZE];
	uint8_t peer_session_id[COMMS_CHANNEL_SESSION_SIZE];

	if (!comms_channel_session_id(local_session_id, peer_session_id))
		return false;

	if (s_has_session && memcmp(local_session_id, s_session_local, sizeof(local_session_id)) == 0 &&
		memcmp(peer_session_id, s_session_peer, sizeof(peer_session_id)) == 0) {
		return true;
	}

	memcpy(s_session_local, local_session_id, sizeof(s_session_local));
	memcpy(s_session_peer, peer_session_id, sizeof(s_session_peer));
	s_has_session = true;
	s_tx_counter = 0;
	s_rx_counter = 0;

	ESP_LOGI(LOG_TAG, "New control session");

	return true;
}

// The salt is the sender's own: each side picks the one its frames are nonced
// with, so replaying a salt to a sender cannot make it repeat a nonce.
static void protocol_build_nonce(
	uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE],
	const uint8_t salt[COMMS_CHANNEL_SESSION_SIZE],
	uint32_t counter,
	uint8_t direction
) {
	memcpy(nonce, salt, COMMS_CHANNEL_SESSION_SIZE);
	protocol_put_be32(&nonce[COMMS_CHANNEL_SESSION_SIZE], counter);
	nonce[COMMS_CHANNEL_SESSION_SIZE + PROTOCOL_INDEX_SIZE] = direction;
	nonce[COMMS_CHANNEL_SESSION_SIZE + PROTOCOL_INDEX_SIZE + 1] = 0;
	nonce[COMMS_CHANNEL_SESSION_SIZE + PROTOCOL_INDEX_SIZE + 2] = 0;
	nonce[COMMS_CHANNEL_SESSION_SIZE + PROTOCOL_INDEX_SIZE + 3] = 0;
}


/*
 * Keys
 */

// Persists a key as the 64 hex characters main.c reads at boot
static bool protocol_key_store(const char* nvs_key, const uint8_t key[PROTOCOL_KEY_SIZE]) {
	static const char hex_digits[] = "0123456789abcdef";
	char hex[(PROTOCOL_KEY_SIZE * 2) + 1];
	nvs_handle_t nvs_handle;

	for (size_t idx = 0; idx < PROTOCOL_KEY_SIZE; idx++) {
		hex[idx * 2] = hex_digits[key[idx] >> 4];
		hex[(idx * 2) + 1] = hex_digits[key[idx] & 0x0F];
	}
	hex[PROTOCOL_KEY_SIZE * 2] = '\0';

	esp_err_t err = nvs_open(PROTOCOL_NVS_NAMESPACE, NVS_READWRITE, &nvs_handle);

	if (err == ESP_OK) {
		err = nvs_set_str(nvs_handle, nvs_key, hex);

		if (err == ESP_OK)
			err = nvs_commit(nvs_handle);

		nvs_close(nvs_handle);
	}

	memset(hex, 0, sizeof(hex));

	return err == ESP_OK;
}

static void protocol_key_erase(const char* nvs_key) {
	nvs_handle_t nvs_handle;

	if (nvs_open(PROTOCOL_NVS_NAMESPACE, NVS_READWRITE, &nvs_handle) != ESP_OK)
		return;

	if (nvs_erase_key(nvs_handle, nvs_key) == ESP_OK)
		nvs_commit(nvs_handle);

	nvs_close(nvs_handle);
}


/*
 * Envelope transmit
 */

static bool protocol_tx_envelope(void) {
	if (!s_ready || !comms_channel_is_open() || !protocol_session_sync())
		return false;

	pb_ostream_t ostream = pb_ostream_from_buffer(&s_tx_frame[PROTOCOL_INDEX_SIZE], PROTOCOL_PAYLOAD_MAX);

	if (!pb_encode(&ostream, Envelope_fields, &s_tx_env)) {
		ESP_LOGE(LOG_TAG, "Unable to encode an envelope: %s", PB_GET_ERROR(&ostream));
		return false;
	}

	const size_t plain_size = ostream.bytes_written;
	const uint32_t counter = s_tx_counter;
	uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE];
	uint8_t tag[XCHACHA20_POLY1305_TAG_SIZE];

	protocol_build_nonce(nonce, s_session_local, counter, PROTOCOL_DIR_DEVICE);
	protocol_put_be32(s_tx_frame, counter);

	// In place: the plaintext already sits where the ciphertext goes, and the
	// nonce is authenticated as associated data right before it
	const bool is_encrypted = xchacha20_poly1305_encrypt(
		s_key_curr,
		nonce,
		s_tx_frame,
		PROTOCOL_INDEX_SIZE,
		&s_tx_frame[PROTOCOL_INDEX_SIZE],
		plain_size,
		tag,
		&s_tx_frame[PROTOCOL_INDEX_SIZE]
	);

	if (!is_encrypted) {
		ESP_LOGE(LOG_TAG, "Unable to encrypt a %u byte message", (unsigned)plain_size);
		return false;
	}

	memcpy(&s_tx_frame[PROTOCOL_INDEX_SIZE + plain_size], tag, sizeof(tag));

	// The counter is only spent once the frame is on the wire: a rejected send
	// must not leave the gap that the receiver treats as a replay.
	if (!comms_channel_tx_msg(s_tx_frame, PROTOCOL_INDEX_SIZE + plain_size + sizeof(tag)))
		return false;

	s_tx_counter = counter + 1;

	return true;
}


/*
 * Responses
 */

static void protocol_fill_response(
	ScanResponse* response,
	ScanPhase phase,
	ScanError error,
	bool final_batch,
	ScanRouteType route,
	ScanProtoType proto
) {
	scan_state_t* scan = scan_get();

	memset(response, 0, sizeof(*response));

	response->scan_route_type = route;
	response->scan_proto_type = proto;
	// @todo No pacing hook in the scan engine yet, so maximum is all it can report
	response->throttler_rate = 0;

	// Single aligned loads: the counters still wrap at 32 bits, the message does not
	response->tx_stat_total = scan->tx_stat_total;
	response->tx_stat_failure = scan->tx_stat_failure;
	response->rx_stat_total = scan->rx_stat_total;
	response->rx_stat_captured = scan->rx_stat_captured;
	response->rx_stat_forwarded = scan->rx_stat_forwarded;
	response->rx_stat_discarded = scan->rx_stat_discarded;
	response->rx_stat_failures = scan->rx_stat_failures;

	response->phase = phase;
	response->error = error;
	response->final_batch = final_batch;
}

static bool protocol_tx_response(
	uint32_t request_id,
	ScanPhase phase,
	ScanError error,
	bool final_batch,
	ScanRouteType route,
	ScanProtoType proto
) {
	memset(&s_tx_env, 0, sizeof(s_tx_env));
	s_tx_env.protocol_version = PROTOCOL_VERSION;
	s_tx_env.request_id = request_id;
	s_tx_env.which_payload = Envelope_response_tag;

	ScanResponse* response = &s_tx_env.payload.response;

	protocol_fill_response(response, phase, error, final_batch, route, proto);

	const size_t entries = protocol_host_queue_peek(response->host_entries, PROTOCOL_HOST_ENTRIES);

	response->host_entries_count = (pb_size_t)entries;

	if (!protocol_tx_envelope())
		return false; // The entries stay queued for the next attempt

	protocol_host_queue_commit(entries);

	return true;
}

static bool protocol_tx_report(uint32_t request_id, ScanPhase phase, ScanError error, bool final_batch) {
	return protocol_tx_response(request_id, phase, error, final_batch, s_scan_route, s_scan_proto);
}

static void protocol_tx_final(uint32_t request_id) {
	// Flush what is queued, then send the marker that ends the scan
	for (size_t batch = 0; batch < PROTOCOL_DRAIN_BATCHES && protocol_host_queue_len() > 0; batch++)
		protocol_tx_report(request_id, ScanPhase_SCAN_PHASE_DONE, ScanError_SCAN_ERROR_NONE, false);

	protocol_tx_report(request_id, ScanPhase_SCAN_PHASE_DONE, ScanError_SCAN_ERROR_NONE, true);
}


/*
 * Requests
 */

static ScanError protocol_parse_ranges(const ScanRequest* request) {
	if (request->address_range_count == 0 || request->address_range_count > PROTOCOL_ADDRESS_RANGES)
		return ScanError_SCAN_ERROR_INVALID_REQUEST;

	if (request->port_range_count == 0 || request->port_range_count > PROTOCOL_PORT_RANGES)
		return ScanError_SCAN_ERROR_INVALID_REQUEST;

	for (size_t idx = 0; idx < request->address_range_count; idx++) {
		const ValueRange* range = &request->address_range[idx];

		// Contract: 4 bytes per IPv4 bound, big-endian, inclusive
		if (range->first.size != sizeof(uint32_t) || range->last.size != sizeof(uint32_t))
			return ScanError_SCAN_ERROR_INVALID_REQUEST;

		s_address_specs[idx].first = protocol_be32(range->first.bytes);
		s_address_specs[idx].last = protocol_be32(range->last.bytes);

		if (s_address_specs[idx].first > s_address_specs[idx].last)
			return ScanError_SCAN_ERROR_INVALID_REQUEST;
	}

	for (size_t idx = 0; idx < request->port_range_count; idx++) {
		const ValueRange* range = &request->port_range[idx];

		if (range->first.size != sizeof(uint16_t) || range->last.size != sizeof(uint16_t))
			return ScanError_SCAN_ERROR_INVALID_REQUEST;

		s_port_specs[idx].first = protocol_be16(range->first.bytes);
		s_port_specs[idx].last = protocol_be16(range->last.bytes);

		if (s_port_specs[idx].first > s_port_specs[idx].last)
			return ScanError_SCAN_ERROR_INVALID_REQUEST;
	}

	return ScanError_SCAN_ERROR_NONE;
}

static ScanError protocol_apply_scan(const ScanRequest* request) {
	if (request->scan_route_type != ScanRouteType_SCAN_ROUTE_IPV4)
		return ScanError_SCAN_ERROR_UNSUPPORTED_ROUTE;

	if (request->scan_proto_type != ScanProtoType_SCAN_TCP_SCAN)
		return ScanError_SCAN_ERROR_UNSUPPORTED_PROTO;

	// Validation first: a malformed request is invalid whether or not a scan is
	// already running
	const ScanError range_error = protocol_parse_ranges(request);

	if (range_error != ScanError_SCAN_ERROR_NONE) {
		ESP_LOGE(LOG_TAG, "Rejecting malformed ranges");
		return range_error;
	}

	if (scan_running())
		return ScanError_SCAN_ERROR_BUSY;

	scan_state_t* scan = scan_get();

	port_range_free(&scan->port_range);
	ipv4range_free(&scan->ip_range.v4);

	if (!port_range_init(&scan->port_range, s_port_specs, request->port_range_count)) {
		ESP_LOGE(LOG_TAG, "Unable to build the port ranges");
		return ScanError_SCAN_ERROR_OUT_OF_MEMORY;
	}

	if (!ipv4range_init(&scan->ip_range.v4, s_address_specs, request->address_range_count)) {
		ESP_LOGE(LOG_TAG, "Unable to build the address ranges");
		port_range_free(&scan->port_range);
		return ScanError_SCAN_ERROR_TOO_MANY_RANGES;
	}

	scanner_start();

	if (!scan_running()) {
		ESP_LOGE(LOG_TAG, "The scan engine refused to start");
		return ScanError_SCAN_ERROR_INTERNAL;
	}

	return ScanError_SCAN_ERROR_NONE;
}

static void protocol_handle_request(const ScanRequest* request, uint32_t request_id) {
	const ScanError error = protocol_apply_scan(request);

	if (error != ScanError_SCAN_ERROR_NONE) {
		ESP_LOGE(LOG_TAG, "Rejecting scan request %u, error %d", (unsigned)request_id, (int)error);

		// A refusal describes what was asked for; every later report describes
		// what is actually running
		protocol_tx_response(
			request_id,
			scan_running() ? ScanPhase_SCAN_PHASE_RUNNING : ScanPhase_SCAN_PHASE_IDLE,
			error,
			false,
			request->scan_route_type,
			request->scan_proto_type
		);
		return;
	}

	s_scan_route = ScanRouteType_SCAN_ROUTE_IPV4;
	s_scan_proto = ScanProtoType_SCAN_TCP_SCAN;
	s_phase = ScanPhase_SCAN_PHASE_RUNNING;
	s_scan_request_id = request_id;
	s_last_status_us = (uint64_t)esp_timer_get_time();
	s_scan_deadline_us = request->duration_ms != 0 ? s_last_status_us + ((uint64_t)request->duration_ms * 1000) : 0;

	ESP_LOGI(
		LOG_TAG,
		"Scan %u started: %u address ranges, %u port ranges, duration %u ms",
		(unsigned)request_id,
		(unsigned)request->address_range_count,
		(unsigned)request->port_range_count,
		(unsigned)request->duration_ms
	);

	protocol_tx_report(request_id, s_phase, ScanError_SCAN_ERROR_NONE, false);
}

static void protocol_handle_stop(const ScanStop* stop, uint32_t request_id) {
	if (scan_running()) {
		s_phase = ScanPhase_SCAN_PHASE_STOPPING;
		scanner_stop();
	}

	s_scan_deadline_us = 0;

	if (stop->drain)
		protocol_tx_final(request_id);
	else
		protocol_tx_report(request_id, ScanPhase_SCAN_PHASE_DONE, ScanError_SCAN_ERROR_NONE, true);

	s_phase = ScanPhase_SCAN_PHASE_IDLE;

	ESP_LOGI(LOG_TAG, "Scan %u stopped", (unsigned)request_id);
}

static void protocol_handle_rekey(const RekeyRequest* request, uint32_t request_id) {
	bool is_accepted = false;

	if (request->new_key.size != PROTOCOL_KEY_SIZE) {
		ESP_LOGE(LOG_TAG, "Rekey refused: %u byte key, expected %u", (unsigned)request->new_key.size, (unsigned)PROTOCOL_KEY_SIZE);
	}
	else if (!protocol_key_is_set(request->new_key.bytes)) {
		ESP_LOGE(LOG_TAG, "Rekey refused: the key is all zeros");
	}
	else if (!protocol_key_store(PROTOCOL_NVS_KEY_NEXT, request->new_key.bytes)) {
		ESP_LOGE(LOG_TAG, "Rekey refused: the new key could not be stored");
	}
	else {
		memcpy(s_key_next, request->new_key.bytes, PROTOCOL_KEY_SIZE);
		s_has_key_next = true;
		is_accepted = true;

		ESP_LOGI(LOG_TAG, "Rekey armed, it becomes active with the first frame sent under it");
	}

	memset(&s_tx_env, 0, sizeof(s_tx_env));
	s_tx_env.protocol_version = PROTOCOL_VERSION;
	s_tx_env.request_id = request_id;
	s_tx_env.which_payload = Envelope_rekey_response_tag;
	s_tx_env.payload.rekey_response.success = is_accepted;

	// Every rekey gets an answer, including a refusal. An armed key whose reply
	// never left is taken back: the host has no way to know it should switch.
	if (!protocol_tx_envelope() && is_accepted) {
		memset(s_key_next, 0, sizeof(s_key_next));
		s_has_key_next = false;
		protocol_key_erase(PROTOCOL_NVS_KEY_NEXT);

		ESP_LOGW(LOG_TAG, "Rekey reply could not be sent, the request is not armed");
	}
}

static bool protocol_config_store_port(nvs_handle_t nvs_handle, const char* port_text) {
	char* parse_end = NULL;
	const unsigned long port = strtoul(port_text, &parse_end, 10);

	if (parse_end == port_text || *parse_end != '\0' || port == 0 || port > 65535) {
		ESP_LOGE(LOG_TAG, "Config refused: \"%s\" is not a port", port_text);
		return false;
	}

	return nvs_set_str(nvs_handle, "comms_host_port", port_text) == ESP_OK;
}

static bool protocol_config_store(const ConfigRequest* request) {
	nvs_handle_t nvs_handle;
	esp_err_t err = nvs_open(PROTOCOL_NVS_NAMESPACE, NVS_READWRITE, &nvs_handle);

	if (err != ESP_OK) {
		ESP_LOGE(LOG_TAG, "Unable to open NVS: %s", esp_err_to_name(err));
		return false;
	}

	bool is_stored = true;

	if (request->has_wifi_sta_ssid)
		is_stored &= nvs_set_str(nvs_handle, "host_wifi_ssid", request->wifi_sta_ssid) == ESP_OK;
	if (request->has_wifi_sta_pass)
		is_stored &= nvs_set_str(nvs_handle, "host_wifi_pass", request->wifi_sta_pass) == ESP_OK;
	if (request->has_comms_host_addr)
		is_stored &= nvs_set_str(nvs_handle, "comms_host_addr", request->comms_host_addr) == ESP_OK;
	if (request->has_comms_host_port)
		is_stored &= protocol_config_store_port(nvs_handle, request->comms_host_port);

	if (is_stored)
		is_stored = nvs_commit(nvs_handle) == ESP_OK;

	nvs_close(nvs_handle);

	return is_stored;
}

static void protocol_handle_config(const ConfigRequest* request, uint32_t request_id) {
	const bool is_stored = protocol_config_store(request);

	if (is_stored)
		ESP_LOGI(LOG_TAG, "Config stored, it applies on the next boot");
	else
		ESP_LOGE(LOG_TAG, "Config request %u could not be stored", (unsigned)request_id);

	memset(&s_tx_env, 0, sizeof(s_tx_env));
	s_tx_env.protocol_version = PROTOCOL_VERSION;
	s_tx_env.request_id = request_id;
	s_tx_env.which_payload = Envelope_config_response_tag;
	s_tx_env.payload.config_response.success = is_stored;

	protocol_tx_envelope();
}

static void protocol_handle_envelope(const Envelope* envelope) {
	switch (envelope->which_payload) {
		case Envelope_request_tag:
			protocol_handle_request(&envelope->payload.request, envelope->request_id);
			break;

		case Envelope_stop_tag:
			protocol_handle_stop(&envelope->payload.stop, envelope->request_id);
			break;

		case Envelope_rekey_request_tag:
			protocol_handle_rekey(&envelope->payload.rekey_request, envelope->request_id);
			break;

		case Envelope_config_request_tag:
			protocol_handle_config(&envelope->payload.config_request, envelope->request_id);
			break;

		case Envelope_response_tag:
		case Envelope_rekey_response_tag:
		case Envelope_config_response_tag:
			ESP_LOGW(LOG_TAG, "Ignoring a host side response");
			break;

		default:
			ESP_LOGW(LOG_TAG, "Ignoring payload %u", (unsigned)envelope->which_payload);
			break;
	}
}


/*
 * Envelope receive
 */

// Decrypts one frame in place. True when the tag verifies.
static bool protocol_decrypt(const uint8_t key[PROTOCOL_KEY_SIZE], const uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE], uint8_t* frame, size_t cipher_size) {
	// The tag sits past the plaintext, so it survives the in-place decrypt
	return xchacha20_poly1305_decrypt(
		key,
		nonce,
		frame,
		PROTOCOL_INDEX_SIZE,
		&frame[PROTOCOL_INDEX_SIZE],
		cipher_size,
		&frame[PROTOCOL_INDEX_SIZE + cipher_size],
		&frame[PROTOCOL_INDEX_SIZE]
	);
}

static void protocol_rx_msg(void* msg_data, size_t msg_size) {
	if (!s_ready || msg_data == NULL || msg_size <= PROTOCOL_INDEX_SIZE + PROTOCOL_TAG_SIZE)
		return;

	if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(PROTOCOL_LOCK_TIMEOUT_MS)) != pdTRUE) {
		ESP_LOGW(LOG_TAG, "Dropping a frame, the protocol lock is busy");
		comms_channel_drop();
		return;
	}

	uint8_t* frame = msg_data;
	const size_t cipher_size = msg_size - PROTOCOL_INDEX_SIZE - PROTOCOL_TAG_SIZE;
	const uint32_t counter = protocol_be32(frame);
	uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE];
	bool is_desync = true;

	// A gap, a replay or a bad tag desynchronises an ordered stream for good:
	// only a new session rebuilds the counters.
	if (!protocol_session_sync()) {
		ESP_LOGW(LOG_TAG, "No session to receive on");
		goto _unlock;
	}

	if (counter != s_rx_counter) {
		ESP_LOGW(LOG_TAG, "Frame %u is out of sequence, expected %u", (unsigned)counter, (unsigned)s_rx_counter);
		goto _unlock;
	}

	protocol_build_nonce(nonce, s_session_peer, counter, PROTOCOL_DIR_HOST);

	// A frame that decrypts with the armed key is the host's proof that it
	// received the rekey reply, so the handover happens here and nowhere else
	if (s_has_key_next && protocol_decrypt(s_key_next, nonce, frame, cipher_size)) {
		memcpy(s_key_curr, s_key_next, sizeof(s_key_curr));
		memset(s_key_next, 0, sizeof(s_key_next));
		s_has_key_next = false;

		ESP_LOGI(LOG_TAG, "Rekey complete, the new key is now in use");

		// Keep the armed copy if the commit fails, so a reboot still accepts both
		if (protocol_key_store(PROTOCOL_NVS_KEY_CURR, s_key_curr))
			protocol_key_erase(PROTOCOL_NVS_KEY_NEXT);
		else
			ESP_LOGE(LOG_TAG, "Unable to store the new key, keeping the armed one as a fallback");
	}
	else if (!protocol_decrypt(s_key_curr, nonce, frame, cipher_size)) {
		ESP_LOGE(LOG_TAG, "Frame %u failed authentication", (unsigned)counter);
		goto _unlock;
	}

	s_rx_counter++;
	is_desync = false;

	pb_istream_t istream = pb_istream_from_buffer(&frame[PROTOCOL_INDEX_SIZE], cipher_size);

	if (!pb_decode(&istream, Envelope_fields, &s_rx_env)) {
		ESP_LOGE(LOG_TAG, "Unable to decode an envelope: %s", PB_GET_ERROR(&istream));
		goto _unlock;
	}

	if (s_rx_env.protocol_version != PROTOCOL_VERSION) {
		ESP_LOGW(LOG_TAG, "Unsupported protocol version %u, expected %u", (unsigned)s_rx_env.protocol_version, (unsigned)PROTOCOL_VERSION);
		goto _unlock;
	}

	protocol_handle_envelope(&s_rx_env);

_unlock:
	xSemaphoreGive(s_lock);

	if (is_desync)
		comms_channel_drop();
}


/*
 * Periodic side
 */

static void protocol_finish_scan(void) {
	s_scan_deadline_us = 0;

	// The TX worker can run out of work while the RX worker is still capturing,
	// so stop the engine before the last message of the scan goes out
	scanner_stop();

	protocol_tx_final(s_scan_request_id);

	s_phase = ScanPhase_SCAN_PHASE_IDLE;

	ESP_LOGI(LOG_TAG, "Scan %u finished", (unsigned)s_scan_request_id);
}

static void protocol_periodic(void) {
	if (!s_ready || xSemaphoreTake(s_lock, pdMS_TO_TICKS(PROTOCOL_LOCK_TIMEOUT_MS)) != pdTRUE)
		return;

	const uint64_t now = (uint64_t)esp_timer_get_time();

	if (s_phase == ScanPhase_SCAN_PHASE_RUNNING && s_scan_deadline_us != 0 && now >= s_scan_deadline_us) {
		ESP_LOGI(LOG_TAG, "Scan %u reached its deadline", (unsigned)s_scan_request_id);

		s_phase = ScanPhase_SCAN_PHASE_STOPPING;
		s_scan_deadline_us = 0;

		if (scan_running())
			scanner_stop();
	}

	if ((s_phase == ScanPhase_SCAN_PHASE_RUNNING || s_phase == ScanPhase_SCAN_PHASE_STOPPING) && !scan_running()) {
		protocol_finish_scan();
		goto _unlock;
	}

	if (!comms_channel_is_open()) {
		// The next session starts with fresh counters and, possibly, a new key
		s_has_session = false;
		goto _unlock;
	}

	const bool has_entries = protocol_host_queue_len() > 0;
	const bool is_status_due = (now - s_last_status_us) >= ((uint64_t)PROTOCOL_STATUS_PERIOD_MS * 1000);

	if (has_entries || is_status_due) {
		s_last_status_us = now;

		const uint64_t dropped = protocol_host_queue_dropped_reset();

		if (dropped != 0)
			ESP_LOGW(LOG_TAG, "Dropped %llu scan results", (unsigned long long)dropped);

		protocol_tx_report(0, s_phase, ScanError_SCAN_ERROR_NONE, false);
	}

_unlock:
	xSemaphoreGive(s_lock);
}

static void protocol_task(void* task_param) {
	_SCN_UNUSED(task_param);

	ESP_LOGI(LOG_TAG, "Protocol task started");

	while (s_ready) {
		ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(PROTOCOL_TICK_MS));
		protocol_periodic();
	}

	s_task_alive = false;

	ESP_LOGI(LOG_TAG, "Protocol task stopped");
	vTaskDelete(NULL);
}


/*
 * Lifecycle
 */

bool protocol_init(const protocol_config_t* config) {
	if (s_ready)
		return true;

	if (config == NULL || config->host_addr == NULL || config->host_addr[0] == '\0' || config->host_port == 0) {
		ESP_LOGE(LOG_TAG, "Invalid control protocol configuration");
		return false;
	}

	// An all-zero key means "not provisioned", and a default key would be worse
	// than no control channel at all
	if (!protocol_key_is_set(config->key_curr)) {
		ESP_LOGE(LOG_TAG, "Refusing an all-zero pre-shared key");
		return false;
	}

	if (s_lock == NULL)
		s_lock = xSemaphoreCreateMutex();

	if (s_lock == NULL) {
		ESP_LOGE(LOG_TAG, "No memory for the protocol lock");
		return false;
	}

	memcpy(s_key_curr, config->key_curr, sizeof(s_key_curr));

	// A reboot in the middle of a rekey comes back armed with both keys
	if (protocol_key_is_set(config->key_next)) {
		memcpy(s_key_next, config->key_next, sizeof(s_key_next));
		s_has_key_next = true;

		ESP_LOGW(LOG_TAG, "An unconfirmed rekey was armed before the reboot, accepting both keys");
	}

	s_phase = ScanPhase_SCAN_PHASE_IDLE;
	s_scan_route = ScanRouteType_SCAN_ROUTE_IPV4;
	s_scan_proto = ScanProtoType_SCAN_TCP_SCAN;
	s_has_session = false;
	s_scan_deadline_us = 0;
	s_last_status_us = 0;

	if (!comms_channel_init())
		return false;

	// Registered before the link opens: the host usually speaks first
	comms_channel_rx_msg_cb(protocol_rx_msg);
	s_ready = true;

	if (!comms_channel_open(config->host_addr, config->host_port)) {
		ESP_LOGE(LOG_TAG, "Unable to open the control channel");
		comms_channel_rx_msg_cb(NULL);
		s_ready = false;
		return false;
	}

	s_task_alive = true;

	if (xTaskCreate(protocol_task, "comms_protocol", PROTOCOL_TASK_STACK, NULL, PROTOCOL_TASK_PRIO, &s_task) != pdPASS) {
		ESP_LOGE(LOG_TAG, "No memory for the protocol task");
		s_task = NULL;
		s_task_alive = false;
		s_ready = false;
		comms_channel_close();
		comms_channel_rx_msg_cb(NULL);
		return false;
	}

	ESP_LOGI(LOG_TAG, "Control protocol ready on %s:%u", config->host_addr, (unsigned)config->host_port);

	return true;
}

void protocol_deinit(void) {
	s_ready = false;

	if (s_task != NULL) {
		xTaskNotifyGive(s_task);

		const TickType_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS(PROTOCOL_LOCK_TIMEOUT_MS * 5);

		while (s_task_alive && xTaskGetTickCount() < deadline)
			vTaskDelay(pdMS_TO_TICKS(10));

		s_task = NULL;
	}

	comms_channel_close();
	comms_channel_rx_msg_cb(NULL);

	// Deleting the lock under a task that may still be using it would be worse
	// than leaking it, and the task only waits on a 250 ms tick
	if (s_lock != NULL && !s_task_alive) {
		vSemaphoreDelete(s_lock);
		s_lock = NULL;
	}
}

bool protocol_is_running(void) {
	return s_ready && s_task_alive;
}

bool protocol_tx_status(uint32_t request_id, bool final_batch) {
	if (!s_ready)
		return false;

	if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(PROTOCOL_LOCK_TIMEOUT_MS)) != pdTRUE)
		return false;

	const bool is_sent = protocol_tx_report(request_id, s_phase, ScanError_SCAN_ERROR_NONE, final_batch);

	xSemaphoreGive(s_lock);

	return is_sent;
}

void protocol_tx_host_entry(const HostEntry* host_entry) {
	if (host_entry == NULL || !s_ready)
		return;

	protocol_host_queue_push(host_entry);

	if (s_task != NULL)
		xTaskNotifyGive(s_task);
}
