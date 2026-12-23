#include "comms-protocol.h"

#include <string.h>

#include <esp_log.h>

#include <pb_decode.h>
#include <pb_encode.h>


// Oneof selectors use the protobuf field tag of the selected payload.
#define ENVELOPE_PAYLOAD_FIRST Envelope_scan_request_tag
#define ENVELOPE_PAYLOAD_LAST  Envelope_error_response_tag


// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool protocol_encode_envelope(
	const Envelope* envelope,
	void* buffer,
	size_t buffer_size,
	size_t* out_size
) {
	if (envelope == NULL || buffer == NULL || out_size == NULL) {
		ESP_LOGE(LOG_TAG, "Invalid envelope encode arguments");
		return false;
	}

	if (
		envelope->which_payload < ENVELOPE_PAYLOAD_FIRST ||
		envelope->which_payload > ENVELOPE_PAYLOAD_LAST
	) {
		ESP_LOGE(LOG_TAG, "Invalid envelope payload selector %u", (unsigned)envelope->which_payload);
		return false;
	}

	pb_ostream_t stream = pb_ostream_from_buffer(buffer, buffer_size);
	if (!pb_encode(&stream, Envelope_fields, envelope)) {
		ESP_LOGE(LOG_TAG, "Failed to encode the envelope: %s", PB_GET_ERROR(&stream));
		return false;
	}

	if (stream.bytes_written == 0) {
		ESP_LOGE(LOG_TAG, "Encoded envelope is empty");
		return false;
	}

	if (stream.bytes_written > PROTOCOL_MESSAGE_MAX_SIZE) {
		ESP_LOGW(
			LOG_TAG,
			"Encoded envelope is too large: %u bytes",
			(unsigned)stream.bytes_written
		);
		return false;
	}

	if (stream.bytes_written > buffer_size) {
		ESP_LOGE(
			LOG_TAG,
			"Encoded envelope does not fit the buffer: %u > %u bytes",
			(unsigned)stream.bytes_written,
			(unsigned)buffer_size
		);
		return false;
	}

	*out_size = stream.bytes_written;
	return true;
}


// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool protocol_decode_envelope(
	const void* buffer,
	size_t buffer_size,
	Envelope* envelope
) {
	if (envelope == NULL) {
		ESP_LOGE(LOG_TAG, "Invalid envelope decode arguments");
		return false;
	}

	memset(envelope, 0, sizeof(*envelope)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

	if (buffer == NULL) {
		ESP_LOGE(LOG_TAG, "Invalid envelope decode arguments");
		return false;
	}

	if (buffer_size == 0) {
		ESP_LOGW(LOG_TAG, "Envelope input buffer is empty");
		return false;
	}

	pb_istream_t stream = pb_istream_from_buffer(buffer, buffer_size);
	if (!pb_decode(&stream, Envelope_fields, envelope)) {
		ESP_LOGW(LOG_TAG, "Failed to decode the envelope: %s", PB_GET_ERROR(&stream));
		memset(envelope, 0, sizeof(*envelope)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		return false;
	}

	if (stream.bytes_left != 0) {
		ESP_LOGW(LOG_TAG, "Envelope has %u trailing bytes", (unsigned)stream.bytes_left);
		memset(envelope, 0, sizeof(*envelope)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		return false;
	}

	if (envelope->which_payload == 0) {
		ESP_LOGW(LOG_TAG, "Envelope is missing a payload");
		memset(envelope, 0, sizeof(*envelope)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		return false;
	}

	if (
		envelope->which_payload < ENVELOPE_PAYLOAD_FIRST ||
		envelope->which_payload > ENVELOPE_PAYLOAD_LAST
	) {
		ESP_LOGW(LOG_TAG, "Invalid envelope payload selector %u", (unsigned)envelope->which_payload);
		memset(envelope, 0, sizeof(*envelope)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		return false;
	}

	return true;
}
