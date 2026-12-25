#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include "ctrl-ipv4range.h"
}

namespace {

uint32_t Addr(const char* text) {
	ipv4range_spec_t spec{};
	EXPECT_TRUE(ipv4range_spec_parse(text, &spec)) << text;
	EXPECT_EQ(spec.first, spec.last) << text;
	return spec.first;
}

struct ExpectedRun {
	uint32_t first;
	uint32_t last;
	size_t first_index;
};

void ExpectSelection(const std::vector<ipv4range_spec_t>& specs, ipv4range_mode_t mode, const std::vector<uint32_t>& expected) {
	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, specs.data(), specs.size()));
	ASSERT_EQ(range.mode, mode);
	ASSERT_EQ(ipv4range_count(&range), expected.size());

	for (uint32_t index = 0; index < expected.size(); index++)
		EXPECT_EQ(ipv4range_select(&range, index), expected[index]) << "index " << index;

	EXPECT_GE(ipv4range_bytes(&range), sizeof(range));
	ipv4range_free(&range);
	EXPECT_EQ(range.mode, IPV4RANGE_EMPTY);
	EXPECT_EQ(ipv4range_count(&range), 0u);
	EXPECT_EQ(ipv4range_bytes(&range), sizeof(range));
	ipv4range_free(&range);
}

std::vector<uint32_t> ExpandRuns(const std::vector<ipv4range_spec_t>& specs) {
	std::vector<uint32_t> expected;
	for (const ipv4range_spec_t& spec : specs) {
		const uint32_t first = std::min(spec.first, spec.last);
		const uint32_t last = std::max(spec.first, spec.last);
		for (uint64_t address = first; address <= last; address++)
			expected.push_back(static_cast<uint32_t>(address));
	}
	std::sort(expected.begin(), expected.end());
	expected.erase(std::unique(expected.begin(), expected.end()), expected.end());
	return expected;
}

TEST(Ipv4RangeTest, ParsesValidSpecs) {
	ipv4range_spec_t spec{};
	ASSERT_TRUE(ipv4range_spec_parse("10.0.0.0/8", &spec));
	EXPECT_EQ(spec.first, 0x0A000000u);
	EXPECT_EQ(spec.last, 0x0AFFFFFFu);

	ASSERT_TRUE(ipv4range_spec_parse("192.168.1.123/24", &spec));
	EXPECT_EQ(spec.first, 0xC0A80100u);
	EXPECT_EQ(spec.last, 0xC0A801FFu);

	ASSERT_TRUE(ipv4range_spec_parse("10.1.2.3/32", &spec));
	EXPECT_EQ(spec.first, 0x0A010203u);
	EXPECT_EQ(spec.last, 0x0A010203u);

	ASSERT_TRUE(ipv4range_spec_parse("10.1.2.3/0", &spec));
	EXPECT_EQ(spec.first, 0u);
	EXPECT_EQ(spec.last, 0xFFFFFFFFu);

	ASSERT_TRUE(ipv4range_spec_parse("10.0.0.1-10.0.0.9", &spec));
	EXPECT_EQ(spec.first, 0x0A000001u);
	EXPECT_EQ(spec.last, 0x0A000009u);

	ASSERT_TRUE(ipv4range_spec_parse("10.0.0.1-9", &spec));
	EXPECT_EQ(spec.first, 0x0A000001u);
	EXPECT_EQ(spec.last, 0x0A000009u);

	ASSERT_TRUE(ipv4range_spec_parse("8.8.8.8", &spec));
	EXPECT_EQ(spec.first, 0x08080808u);
	EXPECT_EQ(spec.last, 0x08080808u);

	ASSERT_TRUE(ipv4range_spec_parse("001.002.003.004", &spec));
	EXPECT_EQ(spec.first, 0x01020304u);
	EXPECT_EQ(spec.last, 0x01020304u);
}

TEST(Ipv4RangeTest, RejectsMalformedSpecs) {
	const char* invalid[] = {
		"",
		".",
		"1.2.3",
		"1.2.3.",
		"1.2.3.4.",
		"1.2.3.256",
		"1.2.3.1000",
		"1.2.3.0004",
		"a.2.3.4",
		"1.2.3.4/33",
		"1.2.3.4/",
		"1.2.3.4/-1",
		"1.2.3.4/24x",
		"1.2.3.4/0001",
		"1.2.3.4-1.2.3.2",
		"1.2.3.4-256",
		"1.2.3.4-1.2.3.5x",
		"1.2.3.4-1.2.3",
		"1.2.3.4-5.6.7.8x",
		"1.2.3.4-",
	};
	ipv4range_spec_t spec{};
	EXPECT_FALSE(ipv4range_spec_parse(nullptr, &spec));
	for (const char* text : invalid)
		EXPECT_FALSE(ipv4range_spec_parse(text, &spec)) << text;
}

TEST(Ipv4RangeTest, EmptyInputs) {
	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, nullptr, 0));
	EXPECT_EQ(range.mode, IPV4RANGE_EMPTY);
	EXPECT_EQ(ipv4range_count(&range), 0u);
	EXPECT_EQ(ipv4range_bytes(&range), sizeof(range));
	uint32_t selected = 123;
	ipv4range_select_addr(&range, 0, reinterpret_cast<ipv4_addr_t*>(&selected));
	EXPECT_EQ(selected, 0u);
	ipv4range_free(&range);

	const ipv4range_spec_t ignored = {1, 2};
	ASSERT_TRUE(ipv4range_init(&range, &ignored, 0));
	EXPECT_EQ(range.mode, IPV4RANGE_EMPTY);
	ipv4range_free(&range);

	ASSERT_TRUE(ipv4range_init(&range, nullptr, 1));
	EXPECT_EQ(range.mode, IPV4RANGE_EMPTY);
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, SingleRangeAndFullDomain) {
	const std::vector<ipv4range_spec_t> single = {{0x0A000000u, 0x0A000003u}};
	ExpectSelection(single, IPV4RANGE_SINGLE, {0x0A000000u, 0x0A000001u, 0x0A000002u, 0x0A000003u});

	const ipv4range_spec_t full = {0u, 0xFFFFFFFFu};
	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, &full, 1));
	ASSERT_EQ(range.mode, IPV4RANGE_SINGLE);
	EXPECT_EQ(ipv4range_count(&range), uint64_t{1} << 32);
	EXPECT_EQ(ipv4range_select(&range, 0), 0u);
	EXPECT_EQ(ipv4range_select(&range, 1), 1u);
	EXPECT_EQ(ipv4range_select(&range, 0xFFFFFFFEu), 0xFFFFFFFEu);
	EXPECT_EQ(ipv4range_select(&range, 0xFFFFFFFFu), 0xFFFFFFFFu);
	EXPECT_EQ(ipv4range_bytes(&range), sizeof(range));
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, SingleHoleMode) {
	const std::vector<ipv4range_spec_t> specs = {{0u, 999u}, {2000u, 0xFFFFFFFFu}};
	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, specs.data(), specs.size()));
	ASSERT_EQ(range.mode, IPV4RANGE_SINGLE_HOLE);
	const uint64_t count = uint64_t{1000} + (uint64_t{0xFFFFFFFFu} - 1999u);
	EXPECT_EQ(ipv4range_count(&range), count);
	EXPECT_EQ(range.hole_count, 1000u);
	EXPECT_EQ(ipv4range_select(&range, 0), 0u);
	EXPECT_EQ(ipv4range_select(&range, 999), 999u);
	EXPECT_EQ(ipv4range_select(&range, 1000), 2000u);
	EXPECT_EQ(ipv4range_select(&range, 1001), 2001u);
	EXPECT_EQ(ipv4range_select(&range, static_cast<uint32_t>(count - 1)), 0xFFFFFFFFu);
	EXPECT_EQ(ipv4range_bytes(&range), sizeof(range));
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, DenseMode) {
	std::vector<ipv4range_spec_t> specs;
	for (uint32_t address = 0; address <= 500; address += 2)
		specs.push_back({address, address});
	const std::vector<uint32_t> expected = ExpandRuns(specs);
	ExpectSelection(specs, IPV4RANGE_DENSE, expected);

	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, specs.data(), specs.size()));
	EXPECT_EQ(ipv4range_bytes(&range), sizeof(range) + expected.size() * sizeof(uint32_t));
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, LinearRunMode) {
	const std::vector<ipv4range_spec_t> specs = {{0, 9}, {100, 109}, {200, 209}};
	ExpectSelection(specs, IPV4RANGE_RUNS_LINEAR, ExpandRuns(specs));
}

TEST(Ipv4RangeTest, BinaryRunMode) {
	std::vector<ipv4range_spec_t> specs;
	for (uint32_t index = 0; index < 64; index++) {
		const uint32_t first = index * 500;
		specs.push_back({first, first + 9});
	}
	const std::vector<uint32_t> expected = ExpandRuns(specs);
	ExpectSelection(specs, IPV4RANGE_RUNS, expected);

	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, specs.data(), specs.size()));
	EXPECT_EQ(ipv4range_bytes(&range), sizeof(range) + specs.size() * 2 * sizeof(uint32_t));
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, HoleRunMode) {
	const std::vector<ipv4range_spec_t> specs = {{0, 999}, {2000, 3999}, {5000, 0xFFFFFFFFu}};
	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, specs.data(), specs.size()));
	ASSERT_EQ(range.mode, IPV4RANGE_RUNS_HOLE);
	const uint64_t count = uint64_t{1000} + 2000u + (uint64_t{0xFFFFFFFFu} - 5000u + 1u);
	EXPECT_EQ(ipv4range_count(&range), count);
	EXPECT_EQ(ipv4range_select(&range, 0), 0u);
	EXPECT_EQ(ipv4range_select(&range, 999), 999u);
	EXPECT_EQ(ipv4range_select(&range, 1000), 2000u);
	EXPECT_EQ(ipv4range_select(&range, 2999), 3999u);
	EXPECT_EQ(ipv4range_select(&range, 3000), 5000u);
	EXPECT_EQ(ipv4range_select(&range, 4000), 6000u);
	EXPECT_EQ(ipv4range_select(&range, static_cast<uint32_t>(count - 1)), 0xFFFFFFFFu);
	EXPECT_EQ(ipv4range_bytes(&range), sizeof(range) + 2u * 2u * sizeof(uint32_t));
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, RejectsTooFragmentedConfiguration) {
	std::vector<ipv4range_spec_t> specs;
	for (uint32_t index = 0; index < 513; index++) {
		const uint32_t address = index * 100000u;
		specs.push_back({address, address});
	}
	ipv4range_t range;
	EXPECT_FALSE(ipv4range_init(&range, specs.data(), specs.size()));
	EXPECT_EQ(range.mode, IPV4RANGE_EMPTY);
	EXPECT_EQ(ipv4range_count(&range), 0u);
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, SortsMergesAndNormalizes) {
	const std::vector<ipv4range_spec_t> specs = {
		{10, 20},
		{5, 8},
		{21, 25},
		{7, 12},
		{30, 30},
		{29, 29},
		{100, 90},
		{10, 20},
	};
	const std::vector<ipv4range_spec_t> normalized = {{5, 25}, {29, 30}, {90, 100}};
	ExpectSelection(specs, IPV4RANGE_RUNS_LINEAR, ExpandRuns(normalized));
}

TEST(Ipv4RangeTest, MergesAdjacentRangesAcross32BitBoundary) {
	const std::vector<ipv4range_spec_t> specs = {
		{0xFFFFFFF0u, 0xFFFFFFFFu},
		{0u, 0x0Fu},
		{0x10u, 0x1Fu},
	};
	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, specs.data(), specs.size()));
	ASSERT_EQ(range.mode, IPV4RANGE_SINGLE_HOLE);
	EXPECT_EQ(ipv4range_select(&range, 0), 0u);
	EXPECT_EQ(ipv4range_select(&range, 0x1F), 0x1F);
	EXPECT_EQ(ipv4range_select(&range, 0x20), 0xFFFFFFF0u);
	EXPECT_EQ(ipv4range_count(&range), uint64_t{0x20} + 16u);
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, SelectAddrUsesNetworkByteOrder) {
	const ipv4range_spec_t spec = {0x0A010203u, 0x0A010203u};
	ipv4range_t range;
	ASSERT_TRUE(ipv4range_init(&range, &spec, 1));
	ipv4_addr_t address{};
	ipv4range_select_addr(&range, 0, &address);
	const uint8_t expected[] = {10, 1, 2, 3};
	EXPECT_EQ(std::memcmp(address.bytes, expected, sizeof(expected)), 0);
	ipv4range_free(&range);
}

TEST(Ipv4RangeTest, ParsesDottedArithmeticEdges) {
	EXPECT_EQ(Addr("0.0.0.0"), 0u);
	EXPECT_EQ(Addr("255.255.255.255"), 0xFFFFFFFFu);
	EXPECT_EQ(Addr("1.2.3.4"), 0x01020304u);

	ipv4range_spec_t spec{};
	ASSERT_TRUE(ipv4range_spec_parse("255.255.255.255-255", &spec));
	EXPECT_EQ(spec.first, 0xFFFFFFFFu);
	EXPECT_EQ(spec.last, 0xFFFFFFFFu);
}

}  // namespace
