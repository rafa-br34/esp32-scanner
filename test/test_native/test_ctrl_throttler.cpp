#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <cstdint>
#include <vector>

#include "mocks/esp_idf_mock.h"

extern "C" {
#include "ctrl-throttler.h"
}

namespace {

using ::testing::_;
using ::testing::ElementsAre;

class ThrottlerTest : public ::testing::Test {
protected:
	MockEspIdf& mock = EspIdfMock();
	uint64_t cycles = 0;
	int frequency_hz = 1000000;
	uint64_t step_cycles = 1;
	std::vector<uint32_t> delays;

	void SetUp() override {
		::testing::Mock::VerifyAndClearExpectations(&mock);
		ON_CALL(mock, ClkCpuFreq()).WillByDefault([this] { return frequency_hz; });
		ON_CALL(mock, CpuGetCycleCount()).WillByDefault([this] {
			cycles += step_cycles;
			return static_cast<uint32_t>(cycles);
		});
		ON_CALL(mock, RomDelayUs(_)).WillByDefault([this](uint32_t microseconds) {
			delays.push_back(microseconds);
			cycles += static_cast<uint64_t>(microseconds) * static_cast<uint64_t>(frequency_hz / 1000000);
		});
	}

	void TearDown() override {
		::testing::Mock::VerifyAndClearExpectations(&mock);
	}

	void Advance(uint64_t amount) {
		cycles += amount;
	}
};

TEST_F(ThrottlerTest, InitAppliesDefaultsAndSamplesTheClock) {
	cycles = 999;
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1234, 0, 0);

	EXPECT_EQ(throttler.prev_batch_time, 1000u);
	EXPECT_EQ(throttler.prev_batch_size, 0u);
	EXPECT_FLOAT_EQ(throttler.current_rate, 0.0f);
	EXPECT_EQ(throttler.target, 1234u);
	EXPECT_EQ(throttler.batch_min, 1u);
	EXPECT_EQ(throttler.batch_max, 1u);
}

TEST_F(ThrottlerTest, SettersNormalizeAndUpdateFields) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 100, 1, 4);

	throttler_set_target(&throttler, 5000);
	EXPECT_EQ(throttler.target, 5000u);

	throttler_set_batch_bounds(&throttler, 0, 0);
	EXPECT_EQ(throttler.batch_min, 1u);
	EXPECT_EQ(throttler.batch_max, 1u);

	throttler_set_batch_bounds(&throttler, 7, 3);
	EXPECT_EQ(throttler.batch_min, 7u);
	EXPECT_EQ(throttler.batch_max, 7u);

	throttler_set_batch_bounds(&throttler, 2, 9);
	EXPECT_EQ(throttler.batch_min, 2u);
	EXPECT_EQ(throttler.batch_max, 9u);
}

TEST_F(ThrottlerTest, FirstCallReturnsMinimumWithoutSleeping) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1000, 10, 64);

	EXPECT_EQ(throttler_next(&throttler), 10u);
	EXPECT_EQ(throttler.prev_batch_size, 10u);
	EXPECT_FLOAT_EQ(throttler.current_rate, 0.0f);
	EXPECT_THAT(delays, ElementsAre());
}

TEST_F(ThrottlerTest, WorkThatUsedTheBudgetDoesNotSleep) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1000, 10, 64);
	ASSERT_EQ(throttler_next(&throttler), 10u);

	Advance(10000);
	EXPECT_EQ(throttler_next(&throttler), 10u);
	EXPECT_NEAR(throttler.current_rate, 1000.0f, 0.2f);
	EXPECT_THAT(delays, ElementsAre());
}

TEST_F(ThrottlerTest, AheadCallerIsPaddedAndBatchIsClampedToMinimum) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1000, 10, 64);
	ASSERT_EQ(throttler_next(&throttler), 10u);

	Advance(1000);
	EXPECT_EQ(throttler_next(&throttler), 10u);
	EXPECT_NEAR(throttler.current_rate, 1000.0f, 0.2f);
	EXPECT_THAT(delays, ElementsAre(8998u));
}

TEST_F(ThrottlerTest, SlowCallerIsNotPadded) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1000, 10, 64);
	ASSERT_EQ(throttler_next(&throttler), 10u);

	Advance(50000);
	EXPECT_EQ(throttler_next(&throttler), 10u);
	EXPECT_NEAR(throttler.current_rate, 200.0f, 0.2f);
	EXPECT_THAT(delays, ElementsAre());
}

TEST_F(ThrottlerTest, LongStallResetsInsteadOfCatchingUp) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1000, 10, 64);
	ASSERT_EQ(throttler_next(&throttler), 10u);

	Advance(static_cast<uint64_t>(frequency_hz) + 1);
	EXPECT_EQ(throttler_next(&throttler), 10u);
	EXPECT_FLOAT_EQ(throttler.current_rate, 0.0f);
	EXPECT_EQ(throttler.prev_batch_size, 10u);
	EXPECT_THAT(delays, ElementsAre());
}

TEST_F(ThrottlerTest, ExcessHeadroomClampsToMaximumBatch) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 10000, 4, 64);
	ASSERT_EQ(throttler_next(&throttler), 4u);

	EXPECT_EQ(throttler_next(&throttler), 64u);
	EXPECT_NEAR(throttler.current_rate, 10000.0f, 0.2f);
	EXPECT_THAT(delays, ElementsAre(398u));
	EXPECT_EQ(throttler.prev_batch_size, 64u);
}

TEST_F(ThrottlerTest, BelowOneHertzCapsThePadding) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1, 2, 2);
	ASSERT_EQ(throttler_next(&throttler), 2u);

	Advance(1);
	EXPECT_EQ(throttler_next(&throttler), 2u);
	EXPECT_NEAR(throttler.current_rate, 2.0f, 0.01f);
	EXPECT_THAT(delays, ElementsAre(999999u));
}

TEST_F(ThrottlerTest, ClockWithoutWholeMicrosecondReturnsImmediately) {
	frequency_hz = 500000;
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1000, 10, 10);
	ASSERT_EQ(throttler_next(&throttler), 10u);

	Advance(1000);
	EXPECT_EQ(throttler_next(&throttler), 10u);
	EXPECT_NEAR(throttler.current_rate, 1000.0f, 0.2f);
	EXPECT_THAT(delays, ElementsAre());
}

TEST_F(ThrottlerTest, TargetAboveClockFrequencyClampsCyclesPerItem) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 2000000, 1, 4);
	ASSERT_EQ(throttler_next(&throttler), 1u);

	Advance(1);
	EXPECT_EQ(throttler_next(&throttler), 1u);
	EXPECT_TRUE(delays.empty());
	EXPECT_GT(throttler.current_rate, 0.0f);
}

TEST_F(ThrottlerTest, ZeroInitializedInstanceIsMadeSafe) {
	ctrl_throttler throttler{};
	EXPECT_EQ(throttler_next(&throttler), 1u);
	EXPECT_EQ(throttler.target, 1u);
	EXPECT_EQ(throttler.batch_min, 1u);
	EXPECT_EQ(throttler.batch_max, 1u);
	EXPECT_FLOAT_EQ(throttler.current_rate, 0.0f);
}

TEST_F(ThrottlerTest, ZeroTargetIsReplacedDefensively) {
	ctrl_throttler throttler{};
	throttler_init(&throttler, 10, 1, 1);
	throttler.target = 0;
	EXPECT_EQ(throttler_next(&throttler), 1u);
	EXPECT_EQ(throttler.target, 1u);
}

TEST_F(ThrottlerTest, UnsignedCycleCountWrapsSafely) {
	if (sizeof(size_t) > sizeof(uint32_t)) {
		GTEST_SKIP() << "32-bit cycle-counter wrap only applies when size_t is 32-bit";
	}
	cycles = 0xFFFFFFF0u;
	ctrl_throttler throttler{};
	throttler_init(&throttler, 1000, 10, 64);
	ASSERT_EQ(throttler_next(&throttler), 10u);

	Advance(10000);
	EXPECT_EQ(throttler_next(&throttler), 10u);
	EXPECT_NEAR(throttler.current_rate, 1000.0f, 0.2f);
}

}  // namespace
