#include <gtest/gtest.h>

#include <cstdint>
#include <set>
#include <vector>

extern "C" {
#include "crypto-blackrock.h"
}

namespace {

TEST(Blackrock32Test, RoundTripsAndStaysInRange) {
	const uint32_t limits[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99, 100, 1000, 65536, 1000003, 0xFFFFFFFFu};

	for (uint32_t limit : limits) {
		for (uint32_t seed : {0u, 1u, 0xDEADBEEFu}) {
			for (size_t rounds : {1u, 2u, 3u, 4u, 8u}) {
				blackrock32_t br;
				blackrock32_init(&br, limit, seed, rounds);

				std::vector<uint32_t> indices;
				if (limit <= 1000) {
					indices.reserve(limit);
					for (uint32_t index = 0; index < limit; index++)
						indices.push_back(index);
				}
				else {
					indices = {0, 1, 2, limit / 2, limit - 2, limit - 1};
				}

				for (uint32_t index : indices) {
					const uint32_t shuffled = blackrock32_shuffle(&br, index);
					EXPECT_LT(shuffled, limit);
					EXPECT_EQ(blackrock32_unshuffle(&br, shuffled), index);
					EXPECT_EQ(blackrock32_shuffle(&br, index), shuffled);
				}
			}
		}
	}
}

TEST(Blackrock32Test, ShuffleIsAPermutation) {
	for (size_t rounds : {1u, 2u, 3u, 4u, 7u}) {
		blackrock32_t br;
		blackrock32_init(&br, 513, 0xA5A5A5A5u, rounds);
		std::set<uint32_t> seen;

		for (uint32_t index = 0; index < 513; index++)
			seen.insert(blackrock32_shuffle(&br, index));

		EXPECT_EQ(seen.size(), 513u);
		EXPECT_EQ(*seen.begin(), 0u);
		EXPECT_EQ(*seen.rbegin(), 512u);
	}
}

TEST(Blackrock32Test, SeedAndRoundChangesChangeTheOrder) {
	blackrock32_t first;
	blackrock32_t second;
	blackrock32_t third;
	blackrock32_init(&first, 10000, 1234, 4);
	blackrock32_init(&second, 10000, 5678, 4);
	blackrock32_init(&third, 10000, 1234, 6);

	bool differs_by_seed = false;
	bool differs_by_rounds = false;

	for (uint32_t index = 0; index < 100; index++) {
		differs_by_seed |= blackrock32_shuffle(&first, index) != blackrock32_shuffle(&second, index);
		differs_by_rounds |= blackrock32_shuffle(&first, index) != blackrock32_shuffle(&third, index);
	}

	EXPECT_TRUE(differs_by_seed);
	EXPECT_TRUE(differs_by_rounds);
}

TEST(Blackrock32Test, HandlesZeroRounds) {
	blackrock32_t br;
	blackrock32_init(&br, 10000, 123, 0);
	for (uint32_t index = 0; index < 100; index++)
		EXPECT_EQ(blackrock32_shuffle(&br, index), index);
}

TEST(Blackrock64Test, RoundTripsAndStaysInRange) {
	const uint64_t limits[] = {
		1,
		2,
		3,
		7,
		8,
		9,
		1000,
		(1ULL << 32) + 17,
		(1ULL << 40) + 999,
		(1ULL << 63) + 12345,
		UINT64_C(0xFFFFFFFE00000001),
	};

	for (uint64_t limit : limits) {
		for (uint32_t seed : {0u, 1u, 0x12345678u}) {
			for (size_t rounds : {1u, 2u, 3u, 4u, 9u}) {
				blackrock64_t br;
				blackrock64_init(&br, limit, seed, rounds);
				EXPECT_GE(static_cast<uint64_t>(br.a) * br.b, limit);
				EXPECT_LE(br.a, UINT32_MAX);
				EXPECT_LE(br.b, UINT32_MAX);

				std::vector<uint64_t> indices = {0, 1, limit / 2, limit - 1};
				if (limit > 2)
					indices.push_back(limit - 2);
				if (limit <= 500) {
					indices.clear();
					for (uint64_t index = 0; index < limit; index++)
						indices.push_back(index);
				}

				for (uint64_t index : indices) {
					const uint64_t shuffled = blackrock64_shuffle(&br, index);
					EXPECT_LT(shuffled, limit);
					EXPECT_EQ(blackrock64_unshuffle(&br, shuffled), index);
					EXPECT_EQ(blackrock64_shuffle(&br, index), shuffled);
				}
			}
		}
	}
}

TEST(Blackrock64Test, ShuffleIsAPermutation) {
	for (size_t rounds : {1u, 2u, 3u, 4u, 8u}) {
		blackrock64_t br;
		blackrock64_init(&br, 777, 0xCAFEBABEu, rounds);
		std::set<uint64_t> seen;
		for (uint64_t index = 0; index < 777; index++)
			seen.insert(blackrock64_shuffle(&br, index));
		EXPECT_EQ(seen.size(), 777u);
	}
}

TEST(Blackrock64Test, LargeLimitUsesWideArithmetic) {
	blackrock64_t br;
	const uint64_t limit = (1ULL << 48) + 987654;
	blackrock64_init(&br, limit, 0xDEADBEEFu, 6);

	const uint64_t samples[] = {
		0,
		1,
		0x100000000ULL,
		0xFFFFFFFFFFFFULL,
		limit / 3,
		limit - 2,
		limit - 1,
	};

	for (uint64_t index : samples) {
		const uint64_t shuffled = blackrock64_shuffle(&br, index);
		EXPECT_LT(shuffled, limit);
		EXPECT_EQ(blackrock64_unshuffle(&br, shuffled), index);
	}
}

}  // namespace
