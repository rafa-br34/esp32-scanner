#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

extern "C" {
#include "comms-protocol.h"
}

namespace {

void CopyString(char* destination, size_t capacity, const char* text) {
	std::memset(destination, 0, capacity);
	std::strncpy(destination, text, capacity - 1);
}

void FillValueRange(ValueRange* range, const uint8_t* first, const uint8_t* last) {
	range->first.size = 4;
	range->last.size = 4;
	std::memcpy(range->first.bytes, first, 4);
	std::memcpy(range->last.bytes, last, 4);
}

TEST(CommsProtocolTest, RoundTripsScanRequest) {
	Envelope input{};
	input.protocol_version = PROTOCOL_VERSION;
	input.request_id = 0x12345678u;
	input.which_payload = Envelope_scan_request_tag;
	ScanRequest& request = input.payload.scan_request;
	request.scan_route_type = ScanRouteType_SCAN_ROUTE_IPV4;
	request.scan_proto_type = ScanProtoType_SCAN_TCP_SCAN;
	request.throttler_rate = 5000;
	request.duration_ms = 1234;
	request.address_range_count = 2;
	request.port_range_count = 1;
	const uint8_t first[] = {10, 0, 0, 0};
	const uint8_t last[] = {10, 255, 255, 255};
	FillValueRange(&request.address_range[0], first, last);
	const uint8_t first2[] = {192, 168, 0, 0};
	const uint8_t last2[] = {192, 168, 0, 255};
	FillValueRange(&request.address_range[1], first2, last2);
	const uint8_t port_first[] = {0, 80};
	const uint8_t port_last[] = {1, 187};
	request.port_range[0].first.size = 2;
	request.port_range[0].last.size = 2;
	std::memcpy(request.port_range[0].first.bytes, port_first, 2);
	std::memcpy(request.port_range[0].last.bytes, port_last, 2);

	std::array<uint8_t, PROTOCOL_MESSAGE_MAX_SIZE> buffer{};
	size_t size = 0;
	ASSERT_TRUE(protocol_encode_envelope(&input, buffer.data(), buffer.size(), &size));
	ASSERT_GT(size, 0u);
	ASSERT_LE(size, PROTOCOL_MESSAGE_MAX_SIZE);

	Envelope decoded;
	std::memset(&decoded, 0xAA, sizeof(decoded));
	ASSERT_TRUE(protocol_decode_envelope(buffer.data(), size, &decoded));
	EXPECT_EQ(decoded.protocol_version, PROTOCOL_VERSION);
	EXPECT_EQ(decoded.request_id, input.request_id);
	EXPECT_EQ(decoded.which_payload, Envelope_scan_request_tag);
	EXPECT_EQ(decoded.payload.scan_request.scan_route_type, ScanRouteType_SCAN_ROUTE_IPV4);
	EXPECT_EQ(decoded.payload.scan_request.scan_proto_type, ScanProtoType_SCAN_TCP_SCAN);
	EXPECT_EQ(decoded.payload.scan_request.throttler_rate, 5000u);
	EXPECT_EQ(decoded.payload.scan_request.duration_ms, 1234u);
	ASSERT_EQ(decoded.payload.scan_request.address_range_count, 2u);
	ASSERT_EQ(decoded.payload.scan_request.port_range_count, 1u);
	EXPECT_EQ(std::memcmp(decoded.payload.scan_request.address_range[0].last.bytes, last, 4), 0);
	EXPECT_EQ(std::memcmp(decoded.payload.scan_request.port_range[0].first.bytes, port_first, 2), 0);

	std::array<uint8_t, PROTOCOL_MESSAGE_MAX_SIZE> reencoded{};
	size_t reencoded_size = 0;
	ASSERT_TRUE(protocol_encode_envelope(&decoded, reencoded.data(), reencoded.size(), &reencoded_size));
	ASSERT_EQ(reencoded_size, size);
	EXPECT_EQ(std::memcmp(reencoded.data(), buffer.data(), size), 0);
}

TEST(CommsProtocolTest, RoundTripsMaximumScanResponse) {
	Envelope input{};
	input.protocol_version = PROTOCOL_VERSION;
	input.request_id = 7;
	input.which_payload = Envelope_scan_response_tag;
	ScanResponse& response = input.payload.scan_response;
	response.scan_route_type = ScanRouteType_SCAN_ROUTE_IPV4;
	response.scan_proto_type = ScanProtoType_SCAN_TCP_SCAN;
	response.throttler_rate = 999;
	response.tx_stat_total = 0x100000001ULL;
	response.tx_stat_failure = 3;
	response.rx_stat_total = 5;
	response.rx_stat_captured = 6;
	response.rx_stat_forwarded = 7;
	response.rx_stat_discarded = 8;
	response.rx_stat_failures = 9;
	response.phase = ScanPhase_SCAN_PHASE_RUNNING;
	response.final_batch = true;
	response.host_entries_count = 64;
	for (size_t index = 0; index < 64; index++) {
		HostEntry& entry = response.host_entries[index];
		entry.host_addr.size = 16;
		for (size_t byte = 0; byte < 16; byte++)
			entry.host_addr.bytes[byte] = static_cast<uint8_t>(index + byte);
		entry.host_port.size = 2;
		entry.host_port.bytes[0] = static_cast<uint8_t>(index >> 8);
		entry.host_port.bytes[1] = static_cast<uint8_t>(index);
		entry.host_state = index % 2 ? HostState_HOST_STATE_TCP_OPEN : HostState_HOST_STATE_TCP_CLOSED;
		entry.host_state_reason = index % 2 ? HostStateReason_HOST_STATE_REASON_SYN_ACK : HostStateReason_HOST_STATE_REASON_RST;
		entry.elapsed_ms = static_cast<uint32_t>(index * 1000);
	}

	std::array<uint8_t, PROTOCOL_MESSAGE_MAX_SIZE> buffer{};
	size_t size = 0;
	ASSERT_TRUE(protocol_encode_envelope(&input, buffer.data(), buffer.size(), &size));
	ASSERT_LE(size, PROTOCOL_MESSAGE_MAX_SIZE);

	Envelope decoded{};
	ASSERT_TRUE(protocol_decode_envelope(buffer.data(), size, &decoded));
	EXPECT_EQ(decoded.which_payload, Envelope_scan_response_tag);
	EXPECT_EQ(decoded.payload.scan_response.tx_stat_total, 0x100000001ULL);
	EXPECT_EQ(decoded.payload.scan_response.tx_stat_failure, 3u);
	EXPECT_EQ(decoded.payload.scan_response.rx_stat_failures, 9u);
	EXPECT_EQ(decoded.payload.scan_response.phase, ScanPhase_SCAN_PHASE_RUNNING);
	EXPECT_TRUE(decoded.payload.scan_response.final_batch);
	ASSERT_EQ(decoded.payload.scan_response.host_entries_count, 64u);
	const HostEntry& entry = decoded.payload.scan_response.host_entries[63];
	EXPECT_EQ(entry.host_addr.size, 16u);
	EXPECT_EQ(entry.host_port.size, 2u);
	EXPECT_EQ(entry.host_port.bytes[0], 0);
	EXPECT_EQ(entry.host_port.bytes[1], 63);
	EXPECT_EQ(entry.host_state, HostState_HOST_STATE_TCP_OPEN);
	EXPECT_EQ(entry.host_state_reason, HostStateReason_HOST_STATE_REASON_SYN_ACK);
	EXPECT_EQ(entry.elapsed_ms, 63000u);
}

TEST(CommsProtocolTest, RoundTripsSmallPayloadVariants) {
	Envelope cancel{};
	cancel.protocol_version = PROTOCOL_VERSION;
	cancel.which_payload = Envelope_scan_stop_tag;
	cancel.payload.scan_stop.drain = true;

	Envelope config_request{};
	config_request.protocol_version = PROTOCOL_VERSION;
	config_request.request_id = 0xABCDEF01u;
	config_request.which_payload = Envelope_config_request_tag;
	ConfigRequest& request = config_request.payload.config_request;
	request.has_wifi_sta_ssid = true;
	CopyString(request.wifi_sta_ssid, sizeof(request.wifi_sta_ssid), "lab-wifi");
	request.has_wifi_sta_pass = true;
	CopyString(request.wifi_sta_pass, sizeof(request.wifi_sta_pass), "secret-pass");
	request.has_comms_host_addr = true;
	CopyString(request.comms_host_addr, sizeof(request.comms_host_addr), "10.0.0.2");
	request.has_comms_host_port = true;
	CopyString(request.comms_host_port, sizeof(request.comms_host_port), "5555");
	request.has_comms_host_key = true;
	CopyString(request.comms_host_key, sizeof(request.comms_host_key), "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");

	Envelope config_response{};
	config_response.protocol_version = PROTOCOL_VERSION;
	config_response.which_payload = Envelope_config_response_tag;
	config_response.payload.config_response.success = true;

	Envelope error = {};
	error.protocol_version = PROTOCOL_VERSION;
	error.request_id = 9;
	error.which_payload = Envelope_error_response_tag;
	error.payload.error_response = ErrorType_ERROR_SCAN_BUSY;

	const Envelope* cases[] = {&cancel, &config_request, &config_response, &error};
	for (const Envelope* input : cases) {
		std::array<uint8_t, PROTOCOL_MESSAGE_MAX_SIZE> buffer{};
		size_t size = 0;
		ASSERT_TRUE(protocol_encode_envelope(input, buffer.data(), buffer.size(), &size));

		Envelope decoded{};
		ASSERT_TRUE(protocol_decode_envelope(buffer.data(), size, &decoded));
		EXPECT_EQ(decoded.protocol_version, input->protocol_version);
		EXPECT_EQ(decoded.request_id, input->request_id);
		EXPECT_EQ(decoded.which_payload, input->which_payload);
	}

	std::array<uint8_t, PROTOCOL_MESSAGE_MAX_SIZE> buffer{};
	size_t size = 0;
	ASSERT_TRUE(protocol_encode_envelope(&config_request, buffer.data(), buffer.size(), &size));
	Envelope decoded{};
	ASSERT_TRUE(protocol_decode_envelope(buffer.data(), size, &decoded));
	EXPECT_TRUE(decoded.payload.config_request.has_wifi_sta_ssid);
	EXPECT_STREQ(decoded.payload.config_request.wifi_sta_ssid, "lab-wifi");
	EXPECT_TRUE(decoded.payload.config_request.has_wifi_sta_pass);
	EXPECT_STREQ(decoded.payload.config_request.wifi_sta_pass, "secret-pass");
	EXPECT_TRUE(decoded.payload.config_request.has_comms_host_addr);
	EXPECT_STREQ(decoded.payload.config_request.comms_host_addr, "10.0.0.2");
	EXPECT_TRUE(decoded.payload.config_request.has_comms_host_port);
	EXPECT_STREQ(decoded.payload.config_request.comms_host_port, "5555");
	EXPECT_TRUE(decoded.payload.config_request.has_comms_host_key);
	EXPECT_STREQ(decoded.payload.config_request.comms_host_key,
		"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
}

TEST(CommsProtocolTest, EncodesAndDecodesDefaultAndZeroValues) {
	Envelope error{};
	error.protocol_version = 0; /* the codec is version-agnostic; the control loop validates it */
	error.which_payload = Envelope_error_response_tag;
	error.payload.error_response = ErrorType_ERROR_NONE;
	std::array<uint8_t, PROTOCOL_MESSAGE_MAX_SIZE> buffer{};
	size_t size = 0;
	ASSERT_TRUE(protocol_encode_envelope(&error, buffer.data(), buffer.size(), &size));
	EXPECT_GT(size, 0u);

	Envelope decoded{};
	ASSERT_TRUE(protocol_decode_envelope(buffer.data(), size, &decoded));
	EXPECT_EQ(decoded.protocol_version, 0u);
	EXPECT_EQ(decoded.which_payload, Envelope_error_response_tag);
	EXPECT_EQ(decoded.payload.error_response, ErrorType_ERROR_NONE);

	Envelope empty_request{};
	empty_request.protocol_version = PROTOCOL_VERSION;
	empty_request.which_payload = Envelope_config_request_tag;
	ASSERT_TRUE(protocol_encode_envelope(&empty_request, buffer.data(), buffer.size(), &size));
	ASSERT_TRUE(protocol_decode_envelope(buffer.data(), size, &decoded));
	EXPECT_EQ(decoded.which_payload, Envelope_config_request_tag);
	EXPECT_FALSE(decoded.payload.config_request.has_wifi_sta_ssid);
}

TEST(CommsProtocolTest, EncodeRejectsInvalidArgumentsAndSelectors) {
	Envelope envelope{};
	envelope.protocol_version = PROTOCOL_VERSION;
	envelope.which_payload = Envelope_config_response_tag;
	envelope.payload.config_response.success = false;
	std::array<uint8_t, PROTOCOL_MESSAGE_MAX_SIZE> buffer{};
	size_t size = 0;

	EXPECT_FALSE(protocol_encode_envelope(nullptr, buffer.data(), buffer.size(), &size));
	EXPECT_FALSE(protocol_encode_envelope(&envelope, nullptr, buffer.size(), &size));
	EXPECT_FALSE(protocol_encode_envelope(&envelope, buffer.data(), buffer.size(), nullptr));

	Envelope invalid = envelope;
	invalid.which_payload = 0;
	EXPECT_FALSE(protocol_encode_envelope(&invalid, buffer.data(), buffer.size(), &size));
	invalid.which_payload = Envelope_error_response_tag + 1;
	EXPECT_FALSE(protocol_encode_envelope(&invalid, buffer.data(), buffer.size(), &size));
	invalid.which_payload = static_cast<pb_size_t>(-1);
	EXPECT_FALSE(protocol_encode_envelope(&invalid, buffer.data(), buffer.size(), &size));

	/* pb_encode fails when its stream cannot fit the complete message. */
	EXPECT_FALSE(protocol_encode_envelope(&envelope, buffer.data(), 0, &size));
	EXPECT_FALSE(protocol_encode_envelope(&envelope, buffer.data(), 1, &size));

	Envelope scan{};
	scan.protocol_version = PROTOCOL_VERSION;
	scan.which_payload = Envelope_scan_request_tag;
	scan.payload.scan_request.address_range_count = 1;
	const uint8_t first[] = {1, 2, 3, 4};
	FillValueRange(&scan.payload.scan_request.address_range[0], first, first);
	EXPECT_FALSE(protocol_encode_envelope(&scan, buffer.data(), 8, &size));
}

TEST(CommsProtocolTest, DecodeRejectsNullEmptyAndMalformedInput) {
	Envelope envelope;
	EXPECT_FALSE(protocol_decode_envelope(nullptr, 1, &envelope));
	EXPECT_FALSE(protocol_decode_envelope(nullptr, 0, nullptr));
	uint8_t one_byte[] = {0x08};
	EXPECT_FALSE(protocol_decode_envelope(one_byte, 0, &envelope));

	std::memset(&envelope, 0xAA, sizeof(envelope));
	EXPECT_FALSE(protocol_decode_envelope(one_byte, 1, &envelope));
	EXPECT_EQ(envelope.which_payload, 0u);
	EXPECT_EQ(envelope.protocol_version, 0u);
	EXPECT_EQ(envelope.request_id, 0u);

	const uint8_t invalid_wire[] = {0xFF, 0xFF, 0xFF, 0xFF};
	std::memset(&envelope, 0xAA, sizeof(envelope));
	EXPECT_FALSE(protocol_decode_envelope(invalid_wire, sizeof(invalid_wire), &envelope));
	EXPECT_EQ(envelope.which_payload, 0u);
}

TEST(CommsProtocolTest, DecodeRejectsTruncatedTrailingAndMissingPayload) {
	Envelope input{};
	input.protocol_version = PROTOCOL_VERSION;
	input.request_id = 42;
	input.which_payload = Envelope_scan_stop_tag;
	input.payload.scan_stop.drain = true;
	std::array<uint8_t, PROTOCOL_MESSAGE_MAX_SIZE> buffer{};
	size_t size = 0;
	ASSERT_TRUE(protocol_encode_envelope(&input, buffer.data(), buffer.size(), &size));

	Envelope envelope;
	EXPECT_FALSE(protocol_decode_envelope(buffer.data(), size - 1, &envelope));
	EXPECT_EQ(envelope.which_payload, 0u);

	std::vector<uint8_t> trailing(buffer.begin(), buffer.begin() + size);
	trailing.push_back(0x08);
	EXPECT_FALSE(protocol_decode_envelope(trailing.data(), trailing.size(), &envelope));
	EXPECT_EQ(envelope.which_payload, 0u);

	const uint8_t no_payload[] = {0x08, 0x01, 0x10, 0x2A};
	EXPECT_FALSE(protocol_decode_envelope(no_payload, sizeof(no_payload), &envelope));
	EXPECT_EQ(envelope.which_payload, 0u);
}

}  // namespace
