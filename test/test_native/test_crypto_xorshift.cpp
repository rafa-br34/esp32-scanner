#include <gtest/gtest.h>

#include <array>
#include <cstring>

#include "mocks/esp_idf_mock.h"

extern "C" {
#include "crypto-xorshift.h"
}

namespace {

TEST(XorShiftTest, XorShift128MatchesReferenceSequence) {
	xorshift128_state_t state;
	xorshift128_init(&state, 123456789, 362436069, 521288629, 88675123);
	const uint32_t expected[] = {
		0x4AC69646u,
		0xC487C338u,
		0x03759330u,
		0xDA9FC52Eu,
		0xA4950C9Du,
		0x5EF18534u,
	};

	for (uint32_t value : expected)
		EXPECT_EQ(xorshift128(&state), value);

	EXPECT_EQ(state.x[0], expected[5]);
}

TEST(XorWOWTest, XorWOWMatchesReferenceSequence) {
	xorwow_state_t state;
	xorwow_init(&state, 123456789, 362436069, 521288629, 88675123, 5783321);
	const uint32_t expected[] = {
		0x723AD4E9u,
		0x5D5776EFu,
		0xA102662Cu,
		0x9EFE81BDu,
		0x7C14B1A2u,
		0x77C2B38Cu,
	};

	for (uint32_t value : expected)
		EXPECT_EQ(xorwow(&state), value);

	EXPECT_EQ(state.counter, 6 * 362437u);
}

TEST(XorWOWTest, HardwareSeedFillsStateAndResetsCounter) {
	std::array<uint8_t, 20> random{};
	for (size_t i = 0; i < random.size(); i++)
		random[i] = static_cast<uint8_t>(0xA0 + i);

	EXPECT_CALL(EspIdfMock(), FillRandom(::testing::_, 20))
		.Times(1)
		.WillOnce([&](void* buffer, size_t size) {
			ASSERT_EQ(size, random.size());
			std::memcpy(buffer, random.data(), random.size());
		});

	xorwow_state_t state{};
	state.counter = 1234;
	xorwow_hw_rng_init(&state);
	EXPECT_EQ(state.counter, 0u);
	EXPECT_EQ(std::memcmp(state.x, random.data(), random.size()), 0);
}

TEST(XorShiftTest, SkipMacrosIgnoreUndesiredValues) {
	xorshift128_state_t state;
	xorshift128_init(&state, 123456789, 362436069, 521288629, 88675123);
	uint32_t first = xorshift128(&state);

	xorshift128_state_t skipped = state;
	xorshift128_init(&skipped, 123456789, 362436069, 521288629, 88675123);
	uint32_t value = 0;
	PRNG_SKIP_VAL(value, xorshift128, &skipped, first);
	EXPECT_NE(value, first);
}

}  // namespace
