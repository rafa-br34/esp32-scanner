#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <vector>

extern "C" {
#include "ctrl-portrange.h"
}

namespace {

std::vector<uint16_t> Expand(const std::vector<port_range_spec_t>& specs) {
	std::vector<uint16_t> ports;
	for (const port_range_spec_t& spec : specs) {
		const uint16_t first = std::min(spec.first, spec.last);
		const uint16_t last = std::max(spec.first, spec.last);
		for (uint32_t port = first; port <= last; port++)
			ports.push_back(static_cast<uint16_t>(port));
	}
	std::sort(ports.begin(), ports.end());
	ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
	return ports;
}

void ExpectSelectionMatches(const std::vector<port_range_spec_t>& specs, port_range_mode_t mode, const std::vector<uint16_t>& expected) {
	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	ASSERT_EQ(range.mode, mode);
	ASSERT_EQ(range.port_count, expected.size());

	for (uint32_t index = 0; index < expected.size(); index++)
		EXPECT_EQ(port_range_select(&range, static_cast<uint16_t>(index)), expected[index]) << "index " << index;

	EXPECT_GE(port_range_bytes(&range), sizeof(range));
	port_range_free(&range);
	EXPECT_EQ(range.mode, PORT_RANGE_EMPTY);
	EXPECT_EQ(range.port_count, 0u);
	EXPECT_EQ(port_range_bytes(&range), sizeof(range));
	port_range_free(&range);
}

TEST(PortRangeTest, EmptyAndSingleRanges) {
	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, nullptr, 0));
	EXPECT_EQ(range.mode, PORT_RANGE_EMPTY);
	EXPECT_EQ(range.port_count, 0u);
	EXPECT_EQ(port_range_bytes(&range), sizeof(range));
	port_range_free(&range);

	const port_range_spec_t none = {1, 2};
	ASSERT_TRUE(port_range_init(&range, &none, 0));
	EXPECT_EQ(range.mode, PORT_RANGE_EMPTY);
	port_range_free(&range);

	ASSERT_TRUE(port_range_init(&range, nullptr, 5));
	EXPECT_EQ(range.mode, PORT_RANGE_EMPTY);
	port_range_free(&range);

	const port_range_spec_t one[] = {{1234, 1234}};
	ExpectSelectionMatches({one[0]}, PORT_RANGE_SINGLE, {1234});

	const port_range_spec_t full[] = {{0, 65535}};
	ASSERT_TRUE(port_range_init(&range, full, 1));
	EXPECT_EQ(range.mode, PORT_RANGE_SINGLE);
	EXPECT_EQ(range.port_count, 65536u);
	EXPECT_EQ(port_range_select(&range, 0), 0);
	EXPECT_EQ(port_range_select(&range, 65535), 65535);
	EXPECT_EQ(port_range_select(&range, 32768), 32768);
	port_range_free(&range);
}

TEST(PortRangeTest, SingleHoleMode) {
	const std::vector<port_range_spec_t> specs = {{0, 99}, {200, 65535}};
	std::vector<uint16_t> expected;
	for (uint32_t port = 0; port < 100; port++)
		expected.push_back(static_cast<uint16_t>(port));
	for (uint32_t port = 200; port < 65536; port++)
		expected.push_back(static_cast<uint16_t>(port));

	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	ASSERT_EQ(range.mode, PORT_RANGE_SINGLE_HOLE);
	EXPECT_EQ(range.port_count, expected.size());
	EXPECT_EQ(range.hole_count, 100);
	EXPECT_EQ(port_range_bytes(&range), sizeof(range));
	for (uint32_t index = 0; index < expected.size(); index++)
		EXPECT_EQ(port_range_select(&range, static_cast<uint16_t>(index)), expected[index]);
	port_range_free(&range);
}

TEST(PortRangeTest, DenseModeStoresEveryPort) {
	std::vector<port_range_spec_t> specs;
	for (uint32_t port = 0; port <= 1000; port += 2)
		specs.push_back({static_cast<uint16_t>(port), static_cast<uint16_t>(port)});

	const std::vector<uint16_t> expected = Expand(specs);
	ExpectSelectionMatches(specs, PORT_RANGE_DENSE, expected);

	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	EXPECT_EQ(port_range_bytes(&range), sizeof(range) + expected.size() * sizeof(uint16_t));
	port_range_free(&range);
}

TEST(PortRangeTest, LinearRunTableMode) {
	const std::vector<port_range_spec_t> specs = {{0, 9}, {100, 109}, {200, 209}};
	ExpectSelectionMatches(specs, PORT_RANGE_RUNS_LINEAR, Expand(specs));

	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	EXPECT_EQ(port_range_bytes(&range), sizeof(range) + specs.size() * 2 * sizeof(uint16_t));
	port_range_free(&range);
}

TEST(PortRangeTest, BinaryRunTableMode) {
	std::vector<port_range_spec_t> specs;
	for (uint32_t index = 0; index < 64; index++) {
		const uint16_t first = static_cast<uint16_t>(index * 500);
		specs.push_back({first, static_cast<uint16_t>(first + 9)});
	}

	const std::vector<uint16_t> expected = Expand(specs);
	ExpectSelectionMatches(specs, PORT_RANGE_RUNS, expected);

	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	EXPECT_EQ(port_range_bytes(&range), sizeof(range) + specs.size() * 2 * sizeof(uint16_t));
	port_range_free(&range);
}

TEST(PortRangeTest, HoleRunTableMode) {
	const std::vector<port_range_spec_t> specs = {{0, 999}, {2000, 3999}, {5000, 65535}};
	std::vector<uint16_t> expected;
	for (uint32_t port = 0; port < 1000; port++)
		expected.push_back(static_cast<uint16_t>(port));
	for (uint32_t port = 2000; port < 4000; port++)
		expected.push_back(static_cast<uint16_t>(port));
	for (uint32_t port = 5000; port < 65536; port++)
		expected.push_back(static_cast<uint16_t>(port));

	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	ASSERT_EQ(range.mode, PORT_RANGE_RUNS_HOLE);
	EXPECT_EQ(range.hole_count, 2000);
	EXPECT_EQ(range.port_count, expected.size());

	for (uint32_t index = 0; index < expected.size(); index++)
		EXPECT_EQ(port_range_select(&range, static_cast<uint16_t>(index)), expected[index]);

	EXPECT_EQ(port_range_bytes(&range), sizeof(range) + 2u * 2u * sizeof(uint16_t));
	port_range_free(&range);
}

TEST(PortRangeTest, BitmapModeCoversFragmentedSets) {
	std::vector<port_range_spec_t> specs;
	std::vector<uint16_t> expected;
	for (uint32_t port = 0; port < 65536; port += 2) {
		specs.push_back({static_cast<uint16_t>(port), static_cast<uint16_t>(port)});
		expected.push_back(static_cast<uint16_t>(port));
	}

	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	ASSERT_EQ(range.mode, PORT_RANGE_BITMAP);
	ASSERT_EQ(range.port_count, expected.size());
	EXPECT_EQ(port_range_bytes(&range), sizeof(range) + 1024u * sizeof(uint64_t) + 256u * sizeof(uint16_t));

	for (uint32_t index = 0; index < expected.size(); index++)
		EXPECT_EQ(port_range_select(&range, static_cast<uint16_t>(index)), expected[index]) << index;

	port_range_free(&range);
	EXPECT_EQ(range.mode, PORT_RANGE_EMPTY);
}

TEST(PortRangeTest, SortsMergesDeduplicatesAndNormalizes) {
	const std::vector<port_range_spec_t> specs = {
		{10, 20},
		{5, 8},
		{21, 25},
		{7, 12},
		{30, 30},
		{29, 29},
		{100, 90},
		{10, 20},
	};
	const std::vector<port_range_spec_t> normalized = {{5, 25}, {29, 30}, {90, 100}};
	const std::vector<uint16_t> expected = Expand(normalized);
	ExpectSelectionMatches(specs, PORT_RANGE_RUNS_LINEAR, expected);
}

TEST(PortRangeTest, AdjacentRangesMergeAcrossByteBoundary) {
	const std::vector<port_range_spec_t> specs = {{0, 255}, {256, 511}, {512, 513}};
	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	EXPECT_EQ(range.mode, PORT_RANGE_SINGLE);
	EXPECT_EQ(range.port_count, 514u);
	EXPECT_EQ(port_range_select(&range, 0), 0);
	EXPECT_EQ(port_range_select(&range, 255), 255);
	EXPECT_EQ(port_range_select(&range, 256), 256);
	EXPECT_EQ(port_range_select(&range, 513), 513);
	port_range_free(&range);
}

TEST(PortRangeTest, SelectionOfLastPortInFullRangeDoesNotOverflow) {
	const std::vector<port_range_spec_t> specs = {{1, 65535}};
	port_range_t range;
	ASSERT_TRUE(port_range_init(&range, specs.data(), specs.size()));
	EXPECT_EQ(range.port_count, 65535u);
	EXPECT_EQ(port_range_select(&range, 65534), 65535);
	port_range_free(&range);
}

}  // namespace
