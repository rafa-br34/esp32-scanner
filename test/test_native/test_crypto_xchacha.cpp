#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include "test_helpers.h"

extern "C" {
#include "crypto-xchacha20-poly1305.h"
}

namespace {

struct XChaChaVector {
	std::array<uint8_t, 32> key;
	std::array<uint8_t, 24> nonce;
	std::vector<uint8_t> aad;
	std::vector<uint8_t> plaintext;
	std::vector<uint8_t> ciphertext;
	std::array<uint8_t, 16> tag;
};

XChaChaVector DraftStyleVector() {
	XChaChaVector vector{};
	vector.key = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
				  0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F};
	for (size_t index = 0; index < vector.nonce.size(); index++)
		vector.nonce[index] = static_cast<uint8_t>(0x40 + index);
	vector.aad = FromHex("5051525354555657");
	vector.plaintext = FromHex(
		"48656c6c6f2c205843686143686132302d506f6c7931333035206f6e20746865204553503332207363616e6e657221");
	vector.ciphertext = FromHex(
		"b9691f9834dcd402b87a16909ecfaf651f171d027c75afdcff9a9a62622165ad2079432d185fbf0e52b28f270be17f");
	vector.tag = {0x26, 0xD3, 0x71, 0xDA, 0x6A, 0x38, 0x6A, 0x77, 0x75, 0x1D, 0x5E, 0x0D, 0xE1, 0x62, 0xA2, 0xF7};
	return vector;
}

TEST(XChaCha20Poly1305Test, MatchesLibsodiumReferenceVector) {
	const XChaChaVector vector = DraftStyleVector();
	std::vector<uint8_t> ciphertext(vector.plaintext.size());
	std::array<uint8_t, 16> tag{};

	ASSERT_TRUE(xchacha20_poly1305_encrypt(
		vector.key.data(),
		vector.nonce.data(),
		vector.aad.data(),
		vector.aad.size(),
		vector.plaintext.data(),
		vector.plaintext.size(),
		tag.data(),
		ciphertext.data()
	));
	EXPECT_EQ(ciphertext, vector.ciphertext);
	EXPECT_EQ(tag, vector.tag);

	std::vector<uint8_t> plaintext(ciphertext.size(), 0xCC);
	ASSERT_TRUE(xchacha20_poly1305_decrypt(
		vector.key.data(),
		vector.nonce.data(),
		vector.aad.data(),
		vector.aad.size(),
		ciphertext.data(),
		ciphertext.size(),
		tag.data(),
		plaintext.data()
	));
	EXPECT_EQ(plaintext, vector.plaintext);
}

TEST(XChaCha20Poly1305Test, RoundTripsAllMessageShapes) {
	std::array<uint8_t, 32> key{};
	std::array<uint8_t, 24> nonce{};
	for (size_t i = 0; i < key.size(); i++)
		key[i] = static_cast<uint8_t>(i * 3 + 1);
	for (size_t i = 0; i < nonce.size(); i++)
		nonce[i] = static_cast<uint8_t>(i * 5 + 7);

	for (size_t length : {0u, 1u, 15u, 16u, 17u, 63u, 64u, 65u, 127u, 128u, 255u, 1024u}) {
		const std::vector<uint8_t> plaintext = Pattern(length);
		const std::vector<uint8_t> aad = Pattern(length % 19, 11, 3);
		std::vector<uint8_t> ciphertext(length);
		std::array<uint8_t, 16> tag{};

		ASSERT_TRUE(xchacha20_poly1305_encrypt(
			key.data(),
			nonce.data(),
			aad.empty() ? nullptr : aad.data(),
			aad.size(),
			plaintext.empty() ? nullptr : plaintext.data(),
			plaintext.size(),
			tag.data(),
			plaintext.empty() ? nullptr : ciphertext.data()
		));

		if (!plaintext.empty())
			EXPECT_NE(ciphertext, plaintext) << length;

		std::vector<uint8_t> output(length, 0xAA);
		ASSERT_TRUE(xchacha20_poly1305_decrypt(
			key.data(),
			nonce.data(),
			aad.empty() ? nullptr : aad.data(),
			aad.size(),
			ciphertext.empty() ? nullptr : ciphertext.data(),
			ciphertext.size(),
			tag.data(),
			output.empty() ? nullptr : output.data()
		));
		EXPECT_EQ(output, plaintext) << length;
	}
}

TEST(XChaCha20Poly1305Test, RejectsEveryTamperedInputWithoutWritingPlaintext) {
	XChaChaVector vector = DraftStyleVector();
	std::array<uint8_t, 16> tag = vector.tag;
	std::vector<uint8_t> ciphertext = vector.ciphertext;
	std::vector<uint8_t> output(ciphertext.size(), 0x5A);
	const std::vector<uint8_t> untouched = output;

	ciphertext[0] ^= 1;
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		vector.key.data(), vector.nonce.data(), vector.aad.data(), vector.aad.size(),
		ciphertext.data(), ciphertext.size(), tag.data(), output.data()
	));
	EXPECT_EQ(output, untouched);
	ciphertext[0] ^= 1;

	tag[7] ^= 0x80;
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		vector.key.data(), vector.nonce.data(), vector.aad.data(), vector.aad.size(),
		ciphertext.data(), ciphertext.size(), tag.data(), output.data()
	));
	EXPECT_EQ(output, untouched);
	tag = vector.tag;

	vector.aad[2] ^= 0x20;
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		vector.key.data(), vector.nonce.data(), vector.aad.data(), vector.aad.size(),
		ciphertext.data(), ciphertext.size(), tag.data(), output.data()
	));
	EXPECT_EQ(output, untouched);
	vector.aad[2] ^= 0x20;

	vector.key[0] ^= 1;
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		vector.key.data(), vector.nonce.data(), vector.aad.data(), vector.aad.size(),
		ciphertext.data(), ciphertext.size(), tag.data(), output.data()
	));
	EXPECT_EQ(output, untouched);
	vector.key[0] ^= 1;

	vector.nonce[0] ^= 1;
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		vector.key.data(), vector.nonce.data(), vector.aad.data(), vector.aad.size(),
		ciphertext.data(), ciphertext.size(), tag.data(), output.data()
	));
	EXPECT_EQ(output, untouched);
}

TEST(XChaCha20Poly1305Test, SupportsInPlaceCrypt) {
	const XChaChaVector vector = DraftStyleVector();
	std::vector<uint8_t> buffer = vector.plaintext;
	std::array<uint8_t, 16> tag{};

	ASSERT_TRUE(xchacha20_poly1305_encrypt(
		vector.key.data(), vector.nonce.data(), vector.aad.data(), vector.aad.size(),
		buffer.data(), buffer.size(), tag.data(), buffer.data()
	));
	EXPECT_EQ(buffer, vector.ciphertext);
	EXPECT_EQ(tag, vector.tag);

	ASSERT_TRUE(xchacha20_poly1305_decrypt(
		vector.key.data(), vector.nonce.data(), vector.aad.data(), vector.aad.size(),
		buffer.data(), buffer.size(), tag.data(), buffer.data()
	));
	EXPECT_EQ(buffer, vector.plaintext);
}

TEST(XChaCha20Poly1305Test, RejectsNullAndOversizedParameters) {
	std::array<uint8_t, 32> key{};
	std::array<uint8_t, 24> nonce{};
	std::array<uint8_t, 16> tag{};
	uint8_t buffer[1] = {};

	EXPECT_FALSE(xchacha20_poly1305_encrypt(
		nullptr, nonce.data(), nullptr, 0, nullptr, 0, tag.data(), nullptr));
	EXPECT_FALSE(xchacha20_poly1305_encrypt(
		key.data(), nullptr, nullptr, 0, nullptr, 0, tag.data(), nullptr));
	EXPECT_FALSE(xchacha20_poly1305_encrypt(
		key.data(), nonce.data(), nullptr, 0, nullptr, 0, nullptr, nullptr));
	EXPECT_FALSE(xchacha20_poly1305_encrypt(
		key.data(), nonce.data(), nullptr, 1, nullptr, 0, tag.data(), nullptr));
	EXPECT_FALSE(xchacha20_poly1305_encrypt(
		key.data(), nonce.data(), nullptr, 0, nullptr, 1, tag.data(), buffer));
	EXPECT_FALSE(xchacha20_poly1305_encrypt(
		key.data(), nonce.data(), nullptr, 0, buffer, 1, tag.data(), nullptr));
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		nullptr, nonce.data(), nullptr, 0, nullptr, 0, tag.data(), nullptr));
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		key.data(), nullptr, nullptr, 0, nullptr, 0, tag.data(), nullptr));
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		key.data(), nonce.data(), nullptr, 0, nullptr, 0, nullptr, nullptr));
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		key.data(), nonce.data(), nullptr, 1, nullptr, 0, tag.data(), nullptr));
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		key.data(), nonce.data(), nullptr, 0, nullptr, 1, tag.data(), buffer));
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		key.data(), nonce.data(), nullptr, 0, buffer, 1, tag.data(), nullptr));

#if SIZE_MAX > UINT32_MAX
	const size_t too_large = (static_cast<size_t>(UINT32_MAX) + 1u) * 64u;
	EXPECT_FALSE(xchacha20_poly1305_encrypt(
		key.data(), nonce.data(), nullptr, 0, buffer, too_large, tag.data(), buffer));
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		key.data(), nonce.data(), nullptr, 0, buffer, too_large, tag.data(), buffer));
#endif
}

TEST(XChaCha20Poly1305Test, EmptyMessageStillAuthenticatesAad) {
	const XChaChaVector vector = DraftStyleVector();
	std::array<uint8_t, 16> tag{};
	const uint8_t aad[] = {0x10, 0x20};
	ASSERT_TRUE(xchacha20_poly1305_encrypt(
		vector.key.data(), vector.nonce.data(), aad, sizeof(aad), nullptr, 0, tag.data(), nullptr));

	EXPECT_TRUE(xchacha20_poly1305_decrypt(
		vector.key.data(), vector.nonce.data(), aad, sizeof(aad), nullptr, 0, tag.data(), nullptr));

	const uint8_t other_aad[] = {0x10, 0x21};
	EXPECT_FALSE(xchacha20_poly1305_decrypt(
		vector.key.data(), vector.nonce.data(), other_aad, sizeof(other_aad), nullptr, 0, tag.data(), nullptr));
}

}  // namespace
