#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include "test_helpers.h"

extern "C" {
#include "crypto-blake2s.h"
#include "crypto-common.h"
#include "crypto-internet-checksum.h"
#include "crypto-xxhash32.h"
}

namespace {

struct BlakeVector {
	size_t length;
	const char* digest;
};

TEST(Blake2sTest, MatchesKnownVectors) {
	const BlakeVector vectors[] = {
		{0, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"},
		{1, "963c6fdf7b25b1931d87b0aef4b3056768274636928ffe2c6687cb2bcc382e7d"},
		{3, "c122d5f36fe1db07bd06eb8966f5e971582c3fae2f345c6d82d0bf665017e950"},
		{63, "7549438fa4f2e981c264c1d188aedc98f2e053e6650b4f18e44cba6c8b047b0f"},
		{64, "ec5c2e428b1498f31810419f76264e484ad3a38aa57ab6925d69404b34d39b27"},
		{65, "aec3cf21358309a18f314c187f77fdd693dc5104c47a2fe6250350305762e89f"},
		{127, "87d3d9d8248c71440b3da2e1ffd803e18092c16ee6d95eb08d0ac9c2a8c77ebf"},
		{128, "a4fa93d738b976899996662f7f7da2f1deb90dd69f4371ce20c9f75d3e192c9a"},
		{129, "c845b5a89c252e333731bd7ae24879d4327519dd3853ba01e09e6c56bd17d38b"},
		{200, "8f7e4e9e8fb5c5e48fba3aa88b9a585074b122c544c5fa9810cc329f4b80c3a5"},
	};

	for (const BlakeVector& vector : vectors) {
		const std::vector<uint8_t> message = Pattern(vector.length);
		std::array<uint8_t, 32> digest{};
		ASSERT_TRUE(blake2s_quick(digest.data(), digest.size(), nullptr, 0, message.data(), message.size()));
		EXPECT_EQ(ToHex(digest), vector.digest) << "length " << vector.length;
	}
}

TEST(Blake2sTest, RfcAbcAndEmptyVectors) {
	const char* abc = "abc";
	std::array<uint8_t, 32> digest{};
	ASSERT_TRUE(blake2s_quick(digest.data(), digest.size(), nullptr, 0, "abc", 3));
	EXPECT_EQ(ToHex(digest), "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");

	ASSERT_TRUE(blake2s_quick(digest.data(), digest.size(), nullptr, 0, abc, 0));
	EXPECT_EQ(ToHex(digest), "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
}

TEST(Blake2sTest, SupportsEveryDigestLength) {
	const std::pair<size_t, const char*> vectors[] = {
		{1, "0d"},
		{2, "d8ce"},
		{4, "df7101d3"},
		{8, "972e9d2cd6de6402"},
		{16, "aa4938119b1dc7b87cbad0ffd200d0ae"},
		{20, "5ae3b99be29b01834c3b508521ede60438f8de17"},
		{31, "6ffb901930ebaf1d3cabe0b60c20de3bc9dd26269325629f1671304fe6bb26"},
		{32, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"},
	};

	for (const auto& [length, expected] : vectors) {
		std::array<uint8_t, 32> digest{};
		ASSERT_TRUE(blake2s_quick(digest.data(), length, nullptr, 0, "abc", 3));
		EXPECT_EQ(ToHex(digest.data(), length), expected);
	}
}

TEST(Blake2sTest, KeyedHashingMatchesRfcReference) {
	const std::vector<uint8_t> key = Pattern(32, 1, 0);
	const std::vector<uint8_t> message = Pattern(200, 1, 0);
	std::array<uint8_t, 32> digest{};

	ASSERT_TRUE(blake2s_quick(digest.data(), digest.size(), key.data(), key.size(), message.data(), message.size()));
	EXPECT_EQ(ToHex(digest), "13c88480a5d00d6c8c7ad2110d76a82d9b70f4fa6696d4e5dd42a066dcaf9920");

	ASSERT_TRUE(blake2s_quick(digest.data(), 16, key.data(), key.size(), "abc", 3));
	EXPECT_EQ(ToHex(digest.data(), 16), "61ba5f165c194692e09d12520cc4c74a");
}

TEST(Blake2sTest, StreamingMatchesOneShotForEverySplit) {
	const std::vector<uint8_t> message = Pattern(200);
	std::array<uint8_t, 32> expected{};
	ASSERT_TRUE(blake2s_quick(expected.data(), expected.size(), nullptr, 0, message.data(), message.size()));

	for (size_t split = 0; split <= message.size(); split += 7) {
		blake2s_ctx_t ctx;
		std::array<uint8_t, 32> digest{};
		ASSERT_TRUE(blake2s_init(&ctx, 32, nullptr, 0));
		blake2s_process(&ctx, message.data(), split);
		blake2s_process(&ctx, message.data() + split, message.size() - split);
		blake2s_finalize(&ctx, digest.data());
		EXPECT_EQ(digest, expected) << "split " << split;
	}
}

TEST(Blake2sTest, RejectsInvalidHashAndKeySizes) {
	blake2s_ctx_t ctx;
	uint8_t digest[32];

	EXPECT_FALSE(blake2s_init(&ctx, 0, nullptr, 0));
	EXPECT_FALSE(blake2s_init(&ctx, 33, nullptr, 0));
	EXPECT_FALSE(blake2s_init(&ctx, 32, nullptr, 33));
	EXPECT_FALSE(blake2s_quick(digest, 0, nullptr, 0, "abc", 3));
	EXPECT_TRUE(blake2s_init(&ctx, 32, nullptr, 0));
}

struct XxhashVector {
	size_t length;
	uint32_t seed0;
	uint32_t seed1;
};

TEST(Xxhash32Test, MatchesKnownVectorsAtEveryLengthBoundary) {
	const XxhashVector vectors[] = {
		{0, 0x02CC5D05u, 0x0B2CB792u},
		{1, 0x8A06DF8Eu, 0xF18C225Eu},
		{2, 0x5E800211u, 0x800D17B0u},
		{3, 0xC86767F3u, 0xCE89B1ECu},
		{4, 0x90EB3D28u, 0xDAE10618u},
		{7, 0x69603428u, 0xE565532Bu},
		{8, 0xA386125Au, 0x43058C58u},
		{14, 0xE7AD8FCCu, 0xC939527Fu},
		{15, 0x74229B8Du, 0xFCFA17C1u},
		{16, 0x09BFC2FCu, 0xDEA107ADu},
		{17, 0x2391C6AAu, 0xE029B4A1u},
		{31, 0xDB47A07Au, 0x080CFC22u},
		{32, 0xBFC993C1u, 0x14D3270Bu},
		{33, 0xE99B8DCCu, 0x5709A063u},
		{63, 0xBD5CA970u, 0xA113CBBBu},
		{64, 0xFE81D682u, 0xFB62545Du},
		{65, 0xF7582174u, 0xDF628BE8u},
		{127, 0x7488185Fu, 0x656FB167u},
		{128, 0x4CAFAFABu, 0x97EB62D1u},
		{255, 0x7669F3A2u, 0x2F6F28B2u},
		{256, 0x5D635458u, 0x9B0A3E8Au},
		{1000, 0x64545A42u, 0x9C47F6D5u},
	};

	for (const XxhashVector& vector : vectors) {
		const std::vector<uint8_t> message = Pattern(vector.length);
		EXPECT_EQ(xxhash32_quick(message.data(), message.size(), 0), vector.seed0) << vector.length;
		EXPECT_EQ(xxhash32_quick(message.data(), message.size(), 1), vector.seed1) << vector.length;
	}
}

TEST(Xxhash32Test, MatchesPublishedXxhash32Vectors) {
	EXPECT_EQ(xxhash32_quick("", 0, 0), 0x02CC5D05u);
	EXPECT_EQ(xxhash32_quick("a", 1, 0), 0x550D7456u);
	EXPECT_EQ(xxhash32_quick("abc", 3, 0), 0x32D153FFu);
	EXPECT_EQ(xxhash32_quick("message digest", 14, 0), 0x7C948494u);
}

TEST(Xxhash32Test, StreamingMatchesOneShotForEveryChunkSize) {
	const std::vector<uint8_t> message = Pattern(301);

	for (uint32_t seed : {0u, 1u, 0xDEADBEEFu}) {
		const uint32_t expected = xxhash32_quick(message.data(), message.size(), seed);

		for (size_t chunk : {1u, 2u, 3u, 7u, 15u, 16u, 17u, 64u}) {
			xxhash32_ctx_t ctx;
			ASSERT_TRUE(xxhash32_init(&ctx, seed));
			for (size_t offset = 0; offset < message.size(); offset += chunk)
				xxhash32_process(&ctx, message.data() + offset, std::min(chunk, message.size() - offset));
			EXPECT_EQ(xxhash32_finalize(&ctx), expected) << "seed " << seed << " chunk " << chunk;
		}
	}
}

TEST(Xxhash32Test, HandlesEmptyAndSubBlockStreams) {
	xxhash32_ctx_t ctx;
	ASSERT_TRUE(xxhash32_init(&ctx, 0));
	xxhash32_process(&ctx, nullptr, 0);
	EXPECT_EQ(xxhash32_finalize(&ctx), 0x02CC5D05u);

	const uint8_t small[] = {1, 2, 3, 4, 5};
	const uint32_t expected = xxhash32_quick(small, sizeof(small), 0);
	ASSERT_TRUE(xxhash32_init(&ctx, 0));
	xxhash32_process(&ctx, small, 2);
	xxhash32_process(&ctx, small + 2, 3);
	EXPECT_EQ(xxhash32_finalize(&ctx), expected);
}

TEST(Xxhash32Test, HandlesUnalignedInput) {
	const std::vector<uint8_t> message = Pattern(263);
	std::vector<uint8_t> unaligned(message.size() + 1);
	std::memcpy(unaligned.data() + 1, message.data(), message.size());
	EXPECT_EQ(xxhash32_quick(unaligned.data() + 1, message.size(), 7), xxhash32_quick(message.data(), message.size(), 7));
}

uint16_t ReferenceInternetChecksum(const std::vector<uint8_t>& bytes) {
	uint32_t sum = 0;
	for (size_t index = 0; index < bytes.size(); index += 2) {
		uint32_t word = static_cast<uint32_t>(bytes[index]) << 8;
		if (index + 1 < bytes.size())
			word |= bytes[index + 1];
		sum += word;
	}
	while (sum > 0xFFFF)
		sum = (sum & 0xFFFF) + (sum >> 16);
	return static_cast<uint16_t>(~sum & 0xFFFF);
}

TEST(InternetChecksumTest, MatchesRfc1071Example) {
	const std::vector<uint8_t> header = FromHex("450000730000400040110000c0a80001c0a800c7");
	const uint16_t wire = ReferenceInternetChecksum(header);
	ASSERT_EQ(wire, 0xB861u);

	const uint8_t wire_bytes[2] = {static_cast<uint8_t>(wire >> 8), static_cast<uint8_t>(wire & 0xFF)};
	EXPECT_EQ(internet_checksum_quick(header.data(), header.size()), NetworkU16ToNativeHost<2>(wire_bytes));
}

TEST(InternetChecksumTest, IncrementalAndQuickAgreeForOddAndEvenSizes) {
	for (size_t size = 0; size <= 64; size++) {
		const std::vector<uint8_t> data = Pattern(size, 37, 11);
		const uint16_t wire = ReferenceInternetChecksum(data);
		const uint8_t wire_bytes[2] = {static_cast<uint8_t>(wire >> 8), static_cast<uint8_t>(wire & 0xFF)};
		const uint16_t expected = NetworkU16ToNativeHost<2>(wire_bytes);
		EXPECT_EQ(internet_checksum_quick(data.data(), data.size()), expected) << size;

		EXPECT_EQ(internet_checksum_finalize(internet_checksum_process(data.data(), data.size(), 0)), expected) << size;
	}
}

TEST(InternetChecksumTest, FoldingHandlesCarriesAndAllOnes) {
	const uint8_t all_ones[] = {0xFF, 0xFF, 0xFF, 0xFF};
	EXPECT_EQ(internet_checksum_finalize(internet_checksum_process(all_ones, sizeof(all_ones), 0)), 0);
	EXPECT_EQ(internet_checksum_quick(all_ones, sizeof(all_ones)), 0);

	EXPECT_EQ(internet_checksum_finalize(0x0001FFFFu), 0xFFFEu);
	EXPECT_EQ(internet_checksum_finalize(0), 0xFFFF);
}

TEST(CryptoCommonTest, ByteOrderHelpersRoundTrip) {
	std::array<uint8_t, 8> bytes{};
	for (size_t offset = 0; offset < 4; offset++) {
		crypto_wr32le(bytes.data() + offset, 0x11223344u);
		EXPECT_EQ(crypto_rd32le(bytes.data() + offset), 0x11223344u);
		EXPECT_EQ(crypto_rd32le_optalign(bytes.data() + offset, 0), 0x11223344u);
	}

	for (size_t offset = 0; offset + 4 <= bytes.size(); offset++) {
		crypto_wr32be(bytes.data() + offset, 0xA1B2C3D4u);
		EXPECT_EQ(crypto_rd32be(bytes.data() + offset), 0xA1B2C3D4u);
		EXPECT_EQ(crypto_rd32be_optalign(bytes.data() + offset, 0), 0xA1B2C3D4u);
	}

	alignas(8) std::array<uint8_t, 8> aligned{};
	crypto_wr64le(aligned.data(), 0x0123456789ABCDEFULL);
	EXPECT_EQ(crypto_rd32le_optalign(aligned.data(), 1), 0x89ABCDEFu);
	EXPECT_EQ(crypto_rd64le_optalign(aligned.data(), 1), 0x0123456789ABCDEFULL);
	crypto_wr64be(aligned.data(), 0x0123456789ABCDEFULL);
	EXPECT_EQ(crypto_rd32be_optalign(aligned.data(), 1), 0x01234567u);
	EXPECT_EQ(crypto_rd64be_optalign(aligned.data(), 1), 0x0123456789ABCDEFULL);
	EXPECT_EQ(crypto_rd16be(aligned.data()), 0x0123u);
}

TEST(CryptoCommonTest, ZeroAndComparisonHelpers) {
	std::array<uint8_t, 8> first{1, 2, 3, 4, 5, 6, 7, 8};
	std::array<uint8_t, 8> second = first;
	EXPECT_TRUE(crypto_compare(first.data(), second.data(), first.size()));
	second[7] ^= 1;
	EXPECT_FALSE(crypto_compare(first.data(), second.data(), first.size()));
	EXPECT_TRUE(crypto_compare(first.data(), second.data(), 7));

	crypto_zero(first.data(), first.size());
	for (uint8_t value : first)
		EXPECT_EQ(value, 0);

	std::array<uint8_t, 8> third{};
	EXPECT_TRUE(crypto_compare(first.data(), third.data(), first.size()));
}

}  // namespace
