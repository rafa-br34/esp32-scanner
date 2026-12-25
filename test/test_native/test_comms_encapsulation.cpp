#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include "mocks/esp_idf_mock.h"
#include "test_helpers.h"

extern "C" {
#include <arpa/inet.h>
#include "comms-encapsulation.h"
}

namespace {

using ::testing::_;

class EncapsulationTest : public ::testing::Test {
protected:
	MockEspIdf& mock = EspIdfMock();

	void SetUp() override {
		::testing::Mock::VerifyAndClearExpectations(&mock);
	}

	void TearDown() override {
		::testing::Mock::VerifyAndClearExpectations(&mock);
	}
};

encap_session_t MakeEstablishedSession() {
	encap_session_t state{};
	state.established = true;
	for (size_t index = 0; index < sizeof(state.session_key); index++)
		state.session_key[index] = static_cast<uint8_t>(index);
	for (size_t index = 0; index < sizeof(state.session_nonce); index++)
		state.session_nonce[index] = static_cast<uint8_t>(0xA0 + index);
	return state;
}

std::vector<uint8_t> BuildFrame(
	const encap_session_t& session,
	uint32_t index,
	uint8_t direction,
	const std::vector<uint8_t>& plaintext
) {
	std::vector<uint8_t> frame(ENCAP_FRAME_HDR_SIZE + plaintext.size(), 0);
	const uint16_t size = htons(static_cast<uint16_t>(frame.size()));
	const uint32_t index_be = htonl(index);
	std::memcpy(frame.data(), &size, sizeof(size));
	std::memcpy(frame.data() + 2, &index_be, sizeof(index_be));

	uint8_t nonce[XCHACHA20_POLY1305_NONCE_SIZE]{};
	std::memcpy(nonce, session.session_nonce, ENCAP_NONCE_SIZE);
	std::memcpy(nonce + ENCAP_NONCE_SIZE, &index_be, sizeof(index_be));
	nonce[20] = direction;

	const bool encrypted = xchacha20_poly1305_encrypt(
		session.session_key,
		nonce,
		frame.data(),
		16,
		plaintext.empty() ? nullptr : plaintext.data(),
		plaintext.size(),
		frame.data() + 16,
		plaintext.empty() ? nullptr : frame.data() + ENCAP_FRAME_HDR_SIZE
	);
	EXPECT_TRUE(encrypted);
	return frame;
}

TEST_F(EncapsulationTest, PrepareClearsSessionStateButKeepsPresharedKey) {
	encap_session_t state;
	std::memset(&state, 0xA5, sizeof(state));
	const auto original_psk = state.preshared_key;
	state.established = true;
	state.src_nonce_ready = true;
	state.dst_nonce_ready = true;
	state.src_msg_count = 123;
	state.dst_msg_count = 456;

	encap_prepare(&state);
	EXPECT_FALSE(state.established);
	EXPECT_FALSE(state.src_nonce_ready);
	EXPECT_FALSE(state.dst_nonce_ready);
	EXPECT_EQ(state.src_msg_count, 0u);
	EXPECT_EQ(state.dst_msg_count, 0u);
	for (uint8_t value : state.src_nonce)
		EXPECT_EQ(value, 0);
	for (uint8_t value : state.dst_nonce)
		EXPECT_EQ(value, 0);
	for (uint8_t value : state.session_key)
		EXPECT_EQ(value, 0);
	for (uint8_t value : state.session_nonce)
		EXPECT_EQ(value, 0);
	EXPECT_EQ(std::memcmp(state.preshared_key, original_psk, sizeof(original_psk)), 0);
}

TEST_F(EncapsulationTest, SourceNonceIsFilledFromEntropySourceAndCopiedOut) {
	std::array<uint8_t, ENCAP_NONCE_SIZE> entropy{};
	for (size_t index = 0; index < entropy.size(); index++)
		entropy[index] = static_cast<uint8_t>(0x40 + index);
	EXPECT_CALL(mock, FillRandom(_, ENCAP_NONCE_SIZE))
		.Times(1)
		.WillOnce([&](void* buffer, size_t size) {
			ASSERT_EQ(size, entropy.size());
			std::memcpy(buffer, entropy.data(), size);
		});

	encap_session_t state{};
	std::array<uint8_t, ENCAP_NONCE_SIZE> returned{};
	encap_get_src_nonce(&state, returned.data());
	EXPECT_TRUE(state.src_nonce_ready);
	EXPECT_EQ(returned, entropy);
	EXPECT_EQ(std::memcmp(state.src_nonce, entropy.data(), entropy.size()), 0);
}

TEST_F(EncapsulationTest, DestinationNonceIsCopiedIntoSession) {
	encap_session_t state{};
	const std::array<uint8_t, ENCAP_NONCE_SIZE> nonce = {
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	};
	encap_set_dst_nonce(&state, nonce.data());
	EXPECT_TRUE(state.dst_nonce_ready);
	EXPECT_EQ(std::memcmp(state.dst_nonce, nonce.data(), nonce.size()), 0);
}

TEST_F(EncapsulationTest, EstablishRequiresBothNonces) {
	encap_session_t state{};
	EXPECT_FALSE(encap_establish(&state));
	state.dst_nonce_ready = true;
	EXPECT_FALSE(encap_establish(&state));
	encap_prepare(&state);
	state.src_nonce_ready = true;
	EXPECT_FALSE(encap_establish(&state));
	EXPECT_FALSE(state.established);
}

TEST_F(EncapsulationTest, EstablishDerivesTheSpecifiedNonceAndKey) {
	const auto psk = Pattern(32, 1, 0);
	const auto seq_bytes = Pattern(16, 1, 0);
	const auto resp_bytes = Pattern(16, 1, 16);

	EXPECT_CALL(mock, FillRandom(_, ENCAP_NONCE_SIZE))
		.Times(1)
		.WillOnce([&](void* buffer, size_t size) {
			std::memcpy(buffer, seq_bytes.data(), size);
		});

	encap_session_t state{};
	std::memcpy(state.preshared_key, psk.data(), psk.size());
	encap_set_dst_nonce(&state, resp_bytes.data());
	uint8_t local[ENCAP_NONCE_SIZE]{};
	encap_get_src_nonce(&state, local);
	ASSERT_TRUE(encap_establish(&state));
	EXPECT_TRUE(state.established);
	EXPECT_EQ(ToHex(state.session_nonce, sizeof(state.session_nonce)), "4a9aa7cdc417988a646c0b4e032f5d03");
	EXPECT_EQ(ToHex(state.session_key, sizeof(state.session_key)),
		"0a5157f8994be5477b01023efcb314c132e7deda5f383589a26b5a0a77385e2b");
}

TEST_F(EncapsulationTest, AllocationHandlesZeroSizeAndFreeClearsFields) {
	encap_msg_buf_t buffer{};
	encap_alloc(&buffer, 0);
	ASSERT_NE(buffer.msg_data, nullptr);
	EXPECT_EQ(buffer.msg_size, 0u);
	encap_free(&buffer);
	EXPECT_EQ(buffer.msg_data, nullptr);
	EXPECT_EQ(buffer.msg_size, 0u);

	encap_alloc(&buffer, 17);
	ASSERT_NE(buffer.msg_data, nullptr);
	EXPECT_EQ(buffer.msg_size, 17u);
	encap_free(&buffer);
	EXPECT_EQ(buffer.msg_data, nullptr);
	EXPECT_EQ(buffer.msg_size, 0u);
}

TEST_F(EncapsulationTest, EncapsulationRequiresAnEstablishedSessionAndValidArguments) {
	encap_session_t state{};
	encap_msg_buf_t output{};
	const char byte = 'x';
	EXPECT_EQ(encap_message_encapsulate(&state, &byte, 1, &output), ENCAP_RES_RECONNECT);

	state = MakeEstablishedSession();
	EXPECT_EQ(encap_message_encapsulate(&state, nullptr, 1, &output), ENCAP_RES_INVALID);
	EXPECT_EQ(encap_message_encapsulate(&state, &byte, 0, &output), ENCAP_RES_INVALID);
	EXPECT_EQ(encap_message_encapsulate(&state, &byte, 1, nullptr), ENCAP_RES_INVALID);
	std::vector<uint8_t> too_large(ENCAP_MSG_MAX_SIZE + 1);
	EXPECT_EQ(encap_message_encapsulate(&state, too_large.data(), too_large.size(), &output), ENCAP_RES_INVALID);
	EXPECT_EQ(state.src_msg_count, 0u);

	state.src_msg_count = ENCAP_MSG_MAX_COUNT;
	EXPECT_EQ(encap_message_encapsulate(&state, &byte, 1, &output), ENCAP_RES_RECONNECT);
	EXPECT_EQ(output.msg_data, nullptr);
}

TEST_F(EncapsulationTest, EncapsulationMatchesFrozenWireVectorAndHeader) {
	encap_session_t state = MakeEstablishedSession();
	encap_msg_buf_t output{};
	const std::vector<uint8_t> plaintext = {'h', 'e', 'l', 'l', 'o'};

	ASSERT_EQ(
		encap_message_encapsulate(&state, plaintext.data(), plaintext.size(), &output),
		ENCAP_RES_OKAY
	);
	ASSERT_EQ(output.msg_size, plaintext.size() + ENCAP_FRAME_HDR_SIZE);
	EXPECT_EQ(ToHex(output.msg_data, output.msg_size),
		"00250000000000000000000000000000a687f64a8cf1a86f5a3862c7cc50e98f6a30207b58");
	EXPECT_EQ(state.src_msg_count, 1u);
	EXPECT_EQ(state.dst_msg_count, 0u);
	encap_free(&output);

	ASSERT_EQ(
		encap_message_encapsulate(&state, "next", 4, &output),
		ENCAP_RES_OKAY
	);
	EXPECT_EQ(state.src_msg_count, 2u);
	const auto* header = static_cast<const encap_msg_hdr_t*>(output.msg_data);
	EXPECT_EQ(ntohs(header->msg_size), output.msg_size);
	EXPECT_EQ(ntohl(header->msg_index), 1u);
	for (uint8_t reserved : header->msg_reserved)
		EXPECT_EQ(reserved, 0);
	encap_free(&output);
}

TEST_F(EncapsulationTest, MaximumPayloadFitsExactlyInMaximumFrame) {
	encap_session_t state = MakeEstablishedSession();
	encap_msg_buf_t output{};
	const std::vector<uint8_t> plaintext = Pattern(ENCAP_MSG_MAX_SIZE);

	ASSERT_EQ(
		encap_message_encapsulate(&state, plaintext.data(), plaintext.size(), &output),
		ENCAP_RES_OKAY
	);
	EXPECT_EQ(output.msg_size, ENCAP_FRAME_MAX_SIZE);
	encap_free(&output);
}

TEST_F(EncapsulationTest, DecapsulationRequiresAnEstablishedSessionAndValidArguments) {
	encap_session_t state = MakeEstablishedSession();
	state.established = false;
	encap_msg_buf_t output{};
	std::array<uint8_t, ENCAP_FRAME_HDR_SIZE> frame{};
	EXPECT_EQ(encap_message_decapsulate(&state, frame.data(), frame.size(), &output), ENCAP_RES_RECONNECT);

	state.established = true;
	std::vector<uint8_t> too_large(ENCAP_FRAME_MAX_SIZE + 1);
	EXPECT_EQ(encap_message_decapsulate(&state, nullptr, ENCAP_FRAME_HDR_SIZE, &output), ENCAP_RES_INVALID);
	EXPECT_EQ(encap_message_decapsulate(&state, frame.data(), ENCAP_FRAME_HDR_SIZE - 1, &output), ENCAP_RES_INVALID);
	EXPECT_EQ(encap_message_decapsulate(&state, frame.data(), frame.size(), nullptr), ENCAP_RES_INVALID);
	EXPECT_EQ(encap_message_decapsulate(&state, too_large.data(), too_large.size(), &output), ENCAP_RES_INVALID);

	state.dst_msg_count = ENCAP_MSG_MAX_COUNT;
	const std::vector<uint8_t> valid = FromHex(
		"00240000000000000000000000000000b48cdb39ad4d50525546eeb4cc8192a0759499e4");
	EXPECT_EQ(encap_message_decapsulate(&state, valid.data(), valid.size(), &output), ENCAP_RES_RECONNECT);
	EXPECT_EQ(output.msg_data, nullptr);
}

TEST_F(EncapsulationTest, DecapsulationAuthenticatesFrozenHostFrames) {
	encap_session_t state = MakeEstablishedSession();
	encap_msg_buf_t output{};
	const std::vector<uint8_t> host_frame = FromHex(
		"00240000000000000000000000000000b48cdb39ad4d50525546eeb4cc8192a0759499e4");

	ASSERT_EQ(
		encap_message_decapsulate(&state, host_frame.data(), host_frame.size(), &output),
		ENCAP_RES_OKAY
	);
	EXPECT_EQ(output.msg_size, 4u);
	EXPECT_EQ(std::memcmp(output.msg_data, "ping", 4), 0);
	EXPECT_EQ(state.dst_msg_count, 1u);
	encap_free(&output);

	const std::vector<uint8_t> second = FromHex(
		"00240000000100000000000000000000676a68c8da0bb8c312f8af2e503a79c0bd208335");
	ASSERT_EQ(
		encap_message_decapsulate(&state, second.data(), second.size(), &output),
		ENCAP_RES_OKAY
	);
	EXPECT_EQ(output.msg_size, 4u);
	EXPECT_EQ(std::memcmp(output.msg_data, "next", 4), 0);
	EXPECT_EQ(state.dst_msg_count, 2u);
	encap_free(&output);
}

TEST_F(EncapsulationTest, RejectsTamperedOrMalformedFramesWithoutAdvancingCounter) {
	encap_session_t state = MakeEstablishedSession();
	encap_msg_buf_t output{};
	const std::vector<uint8_t> original = BuildFrame(state, 0, ENCAP_DIR_DST_TO_SRC, {'p', 'i', 'n', 'g'});

	auto expect_rejected = [&](const std::vector<uint8_t>& frame, encap_result_t expected, uint32_t counter) {
		output = {nullptr, 0};
		EXPECT_EQ(encap_message_decapsulate(&state, frame.data(), frame.size(), &output), expected);
		EXPECT_EQ(state.dst_msg_count, counter);
		if (expected == ENCAP_RES_OKAY) {
			EXPECT_NE(output.msg_data, nullptr);
			EXPECT_EQ(output.msg_size, 4u);
			encap_free(&output);
		}
		else {
			EXPECT_EQ(output.msg_data, nullptr);
			EXPECT_EQ(output.msg_size, 0u);
		}
	};

	std::vector<uint8_t> modified = original;
	modified.back() ^= 1;
	expect_rejected(modified, ENCAP_RES_RECONNECT, 0);

	modified = original;
	modified[20] ^= 1; /* authentication tag */
	expect_rejected(modified, ENCAP_RES_RECONNECT, 0);

	modified = original;
	modified[2] ^= 1; /* message index does not match the receiver's counter */
	expect_rejected(modified, ENCAP_RES_RECONNECT, 0);

	modified = original;
	modified[0] ^= 1; /* size header no longer matches the frame */
	expect_rejected(modified, ENCAP_RES_RECONNECT, 0);

	modified = original;
	modified.resize(modified.size() - 1);
	expect_rejected(modified, ENCAP_RES_RECONNECT, 0);

	expect_rejected(original, ENCAP_RES_OKAY, 1);
	expect_rejected(original, ENCAP_RES_RECONNECT, 1);
}

TEST_F(EncapsulationTest, MaximumFrameCanBeDecapsulated) {
	encap_session_t state = MakeEstablishedSession();
	const std::vector<uint8_t> plaintext = Pattern(ENCAP_MSG_MAX_SIZE);
	const std::vector<uint8_t> frame = BuildFrame(state, 0, ENCAP_DIR_DST_TO_SRC, plaintext);
	ASSERT_EQ(frame.size(), ENCAP_FRAME_MAX_SIZE);

	encap_msg_buf_t output{};
	ASSERT_EQ(
		encap_message_decapsulate(&state, frame.data(), frame.size(), &output),
		ENCAP_RES_OKAY
	);
	EXPECT_EQ(output.msg_size, plaintext.size());
	EXPECT_EQ(std::memcmp(output.msg_data, plaintext.data(), plaintext.size()), 0);
	encap_free(&output);
}

}  // namespace
