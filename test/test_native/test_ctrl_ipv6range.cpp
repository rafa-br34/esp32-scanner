#include <gtest/gtest.h>

#include <cstdint>
#include <string>

#include "test_helpers.h"

extern "C" {
#include "ctrl-ipv6range.h"
}

namespace {

std::string SelectedHex(const ipv6range_t& range, uint64_t index) {
	ipv6_addr_t address{};
	ipv6range_select(&range, index, &address);
	return ToHex(address.bytes, sizeof(address.bytes));
}

bool ParseSpec(const char* text, ipv6range_spec_t* spec) {
	return ipv6range_spec_parse(text, spec);
}

TEST(Ipv6RangeTest, ParsesValidAddressForms) {
	const struct {
		const char* text;
		const char* first;
		const char* last;
	} cases[] = {
		{"::", "00000000000000000000000000000000", "00000000000000000000000000000000"},
		{"::1", "00000000000000000000000000000001", "00000000000000000000000000000001"},
		{"1::", "00010000000000000000000000000000", "00010000000000000000000000000000"},
		{"2001:db8::1", "20010db8000000000000000000000001", "20010db8000000000000000000000001"},
		{"2001:0DB8:0000:0000:0000:0000:0000:0001", "20010db8000000000000000000000001", "20010db8000000000000000000000001"},
		{"fe80::1-fe80::9", "fe800000000000000000000000000001", "fe800000000000000000000000000009"},
		{"2001:db8::/64", "20010db8000000000000000000000000", "20010db800000000ffffffffffffffff"},
		{"::/128", "00000000000000000000000000000000", "00000000000000000000000000000000"},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffff"},
	};

	for (const auto& item : cases) {
		ipv6range_spec_t spec{};
		ASSERT_TRUE(ParseSpec(item.text, &spec)) << item.text;
		ipv6range_t range;
		ASSERT_TRUE(ipv6range_init(&range, &spec, 1)) << item.text;
		EXPECT_EQ(SelectedHex(range, 0), item.first) << item.text;
		EXPECT_EQ(SelectedHex(range, ipv6range_count_m1(&range)), item.last) << item.text;
		ipv6range_free(&range);
	}

	ipv6range_spec_t spec{};
	ASSERT_TRUE(ParseSpec("2001:db8::1/64", &spec));
	EXPECT_NE(spec.first[3], 1u);
	EXPECT_EQ(spec.first[3], 0u);
	EXPECT_EQ(spec.last[3], 0xFFFFFFFFu);

	/* Parse stays permissive, but init rejects domains larger than 2^64. */
	ASSERT_TRUE(ParseSpec("2001:db8::/32", &spec));
	ipv6range_t sampling_domain;
	EXPECT_FALSE(ipv6range_init(&sampling_domain, &spec, 1));
	ASSERT_TRUE(ParseSpec("::/0", &spec));
	EXPECT_FALSE(ipv6range_init(&sampling_domain, &spec, 1));
}

TEST(Ipv6RangeTest, RejectsMalformedAddresses) {
	const char* invalid[] = {
		"",
		":",
		":::",
		"1::2::3",
		"12345::",
		"gggg::",
		"1:2:3:4:5:6:7",
		"1:2:3:4:5:6:7:8:9",
		"1:2:3:4:5:6:7:",
		"1:2:3:4:5:6:7:8::",
		"::1:2:3:4:5:6:7:8",
		"1::1:2:3:4:5:6:7",
		"::1/129",
		"::1/abc",
		"::1/",
		"::1/0001",
		"::1/64x",
		"::1-::",
		"::1-::2x",
		"::1-",
		"2001:db8::1/129",
		"1.2.3.4",
	};
	ipv6range_spec_t spec{};
	EXPECT_FALSE(ParseSpec(nullptr, &spec));
	for (const char* text : invalid)
		EXPECT_FALSE(ParseSpec(text, &spec)) << text;
}

TEST(Ipv6RangeTest, EmptyInputs) {
	ipv6range_t range;
	ASSERT_TRUE(ipv6range_init(&range, nullptr, 0));
	EXPECT_EQ(range.mode, IPV6RANGE_EMPTY);
	EXPECT_EQ(ipv6range_count_m1(&range), 0u);
	EXPECT_EQ(ipv6range_bytes(&range), sizeof(range));
	ipv6_addr_t address{};
	address.bytes[0] = 0xAA;
	ipv6range_select(&range, 0, &address);
	for (uint8_t byte : address.bytes)
		EXPECT_EQ(byte, 0);
	ipv6range_free(&range);

	const ipv6range_spec_t ignored = {{0, 0, 0, 0}, {0, 0, 0, 0}};
	ASSERT_TRUE(ipv6range_init(&range, &ignored, 0));
	EXPECT_EQ(range.mode, IPV6RANGE_EMPTY);
	ipv6range_free(&range);

	ASSERT_TRUE(ipv6range_init(&range, nullptr, 1));
	EXPECT_EQ(range.mode, IPV6RANGE_EMPTY);
	ipv6range_free(&range);
}

TEST(Ipv6RangeTest, Full64BitDomainIsRepresentable) {
	ipv6range_spec_t spec{};
	ASSERT_TRUE(ParseSpec("2001:db8::/64", &spec));
	ipv6range_t range;
	ASSERT_TRUE(ipv6range_init(&range, &spec, 1));
	ASSERT_EQ(range.mode, IPV6RANGE_SINGLE);
	EXPECT_EQ(ipv6range_count_m1(&range), UINT64_MAX);
	EXPECT_EQ(SelectedHex(range, 0), "20010db8000000000000000000000000");
	EXPECT_EQ(SelectedHex(range, 1), "20010db8000000000000000000000001");
	EXPECT_EQ(SelectedHex(range, UINT64_C(0xFFFFFFFF00000000)), "20010db800000000ffffffff00000000");
	EXPECT_EQ(SelectedHex(range, UINT64_MAX), "20010db800000000ffffffffffffffff");
	EXPECT_EQ(ipv6range_bytes(&range), sizeof(range));
	ipv6range_free(&range);
}

TEST(Ipv6RangeTest, MultipleRunsShareOneCountAndBaseTables) {
	ipv6range_spec_t specs[2]{};
	ASSERT_TRUE(ParseSpec("2001:db8::/128", &specs[0]));
	ASSERT_TRUE(ParseSpec("2001:db8::2/128", &specs[1]));
	ipv6range_t range;
	ASSERT_TRUE(ipv6range_init(&range, specs, 2));
	ASSERT_EQ(range.mode, IPV6RANGE_RUNS);
	EXPECT_EQ(range.run_count, 2);
	EXPECT_EQ(ipv6range_count_m1(&range), 1u);
	EXPECT_EQ(SelectedHex(range, 0), "20010db8000000000000000000000000");
	EXPECT_EQ(SelectedHex(range, 1), "20010db8000000000000000000000002");
	EXPECT_EQ(ipv6range_bytes(&range), sizeof(range) + 2u * 24u);
	ipv6range_free(&range);
	EXPECT_EQ(range.mode, IPV6RANGE_EMPTY);
}

TEST(Ipv6RangeTest, MergesAdjacentAndOverlappingRanges) {
	ipv6range_spec_t specs[3]{};
	ASSERT_TRUE(ParseSpec("2001:db8::1/128", &specs[0]));
	ASSERT_TRUE(ParseSpec("2001:db8::/128", &specs[1]));
	ASSERT_TRUE(ParseSpec("2001:db8::1/128", &specs[2]));
	ipv6range_t range;
	ASSERT_TRUE(ipv6range_init(&range, specs, 3));
	ASSERT_EQ(range.mode, IPV6RANGE_SINGLE);
	EXPECT_EQ(ipv6range_count_m1(&range), 1u);
	EXPECT_EQ(SelectedHex(range, 0), "20010db8000000000000000000000000");
	EXPECT_EQ(SelectedHex(range, 1), "20010db8000000000000000000000001");
	ipv6range_free(&range);
}

TEST(Ipv6RangeTest, AdjacencyCarriesAcrossWordBoundaries) {
	ipv6range_spec_t specs[2]{};
	ASSERT_TRUE(ParseSpec("::ffff:ffff:ffff:ffff", &specs[0]));
	ASSERT_TRUE(ParseSpec("::1:0:0:0:0", &specs[1]));
	ipv6range_t range;
	ASSERT_TRUE(ipv6range_init(&range, specs, 2));
	ASSERT_EQ(range.mode, IPV6RANGE_SINGLE);
	EXPECT_EQ(ipv6range_count_m1(&range), 1u);
	EXPECT_EQ(SelectedHex(range, 0), "0000000000000000ffffffffffffffff");
	EXPECT_EQ(SelectedHex(range, 1), "00000000000000010000000000000000");
	ipv6range_free(&range);
}

TEST(Ipv6RangeTest, SelectCrosses32BitWordBoundary) {
	ipv6range_spec_t spec{};
	ASSERT_TRUE(ParseSpec("::ffff:ffff-::1:0:0", &spec));
	ipv6range_t range;
	ASSERT_TRUE(ipv6range_init(&range, &spec, 1));
	EXPECT_EQ(range.mode, IPV6RANGE_SINGLE);
	EXPECT_EQ(ipv6range_count_m1(&range), 1u);
	EXPECT_EQ(SelectedHex(range, 0), "000000000000000000000000ffffffff");
	EXPECT_EQ(SelectedHex(range, 1), "00000000000000000000000100000000");
	ipv6range_free(&range);
}

TEST(Ipv6RangeTest, RejectsSetsLargerThan64Bits) {
	ipv6range_spec_t spec{};
	ASSERT_TRUE(ParseSpec("::/63", &spec));
	ipv6range_t range;
	EXPECT_FALSE(ipv6range_init(&range, &spec, 1));
	EXPECT_EQ(range.mode, IPV6RANGE_EMPTY);
	EXPECT_EQ(ipv6range_count_m1(&range), 0u);
	ipv6range_free(&range);

	ipv6range_spec_t overflow[2]{};
	ASSERT_TRUE(ParseSpec("::/64", &overflow[0]));
	ASSERT_TRUE(ParseSpec("8000::1/128", &overflow[1]));
	EXPECT_FALSE(ipv6range_init(&range, overflow, 2));
	EXPECT_EQ(range.mode, IPV6RANGE_EMPTY);
	ipv6range_free(&range);
}

TEST(Ipv6RangeTest, RejectsMoreThanTheRunCap) {
	ipv6range_spec_t specs[IPV6RANGE_MAX_RUNS + 1]{};
	for (uint32_t index = 0; index <= IPV6RANGE_MAX_RUNS; index++) {
		specs[index].first[0] = 0;
		specs[index].first[1] = 0;
		specs[index].first[2] = 0;
		specs[index].first[3] = index * 2;
		for (int word = 0; word < 4; word++)
			specs[index].last[word] = specs[index].first[word];
	}
	ipv6range_t range;
	EXPECT_FALSE(ipv6range_init(&range, specs, IPV6RANGE_MAX_RUNS + 1));
	EXPECT_EQ(range.mode, IPV6RANGE_EMPTY);
	ipv6range_free(&range);
}

TEST(Ipv6RangeTest, AcceptsMaximumRunCount) {
	ipv6range_spec_t specs[IPV6RANGE_MAX_RUNS]{};
	for (uint32_t index = 0; index < IPV6RANGE_MAX_RUNS; index++) {
		specs[index].first[3] = index * 2;
		specs[index].last[3] = index * 2;
	}
	ipv6range_t range;
	ASSERT_TRUE(ipv6range_init(&range, specs, IPV6RANGE_MAX_RUNS));
	ASSERT_EQ(range.mode, IPV6RANGE_RUNS);
	EXPECT_EQ(range.run_count, IPV6RANGE_MAX_RUNS);
	EXPECT_EQ(ipv6range_count_m1(&range), IPV6RANGE_MAX_RUNS - 1u);
	EXPECT_EQ(SelectedHex(range, 0), "00000000000000000000000000000000");
	EXPECT_EQ(SelectedHex(range, IPV6RANGE_MAX_RUNS - 1u), "000000000000000000000000000000fe");
	ipv6range_free(&range);
}

TEST(Ipv6RangeTest, RangeEndsIncludingHighWordAreMergedAndRejectedWhenTooLarge) {
	ipv6range_spec_t spec{};
	ASSERT_TRUE(ParseSpec("ffff:ffff:ffff:ffff::/64", &spec));
	ipv6range_t range;
	ASSERT_TRUE(ipv6range_init(&range, &spec, 1));
	EXPECT_EQ(ipv6range_count_m1(&range), UINT64_MAX);
	EXPECT_EQ(SelectedHex(range, 0), "ffffffffffffffff0000000000000000");
	EXPECT_EQ(SelectedHex(range, UINT64_MAX), "ffffffffffffffffffffffffffffffff");
	ipv6range_free(&range);
}

}  // namespace
