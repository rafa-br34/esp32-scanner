#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include "mocks/leds_mock.h"

extern "C" {
#include "ctrl-status.h"
}

namespace {

using ::testing::_;
using ::testing::InSequence;

class StatusTest : public ::testing::Test {
protected:
	MockLeds& leds = LedsMock();

	void SetUp() override {
		::testing::Mock::VerifyAndClearExpectations(&leds);
		status_curr_set(CTRL_STATUS_SYS_INIT);
		::testing::Mock::VerifyAndClearExpectations(&leds);
		ASSERT_EQ(status_curr_get(), CTRL_STATUS_SYS_INIT);
	}

	void TearDown() override {
		::testing::Mock::VerifyAndClearExpectations(&leds);
	}
};

TEST_F(StatusTest, EveryStatusAppliesItsDocumentedLedConfig) {
	InSequence sequence;
	EXPECT_CALL(leds, RgbSetColor(60, 40, 0));
	EXPECT_CALL(leds, StaticSetBrightness(48));
	EXPECT_CALL(leds, RgbSetColor(0, 30, 0));
	EXPECT_CALL(leds, StaticSetBrightness(16));
	EXPECT_CALL(leds, RgbSetColor(40, 0, 0));
	EXPECT_CALL(leds, StaticSetBrightness(200));
	EXPECT_CALL(leds, RgbSetColor(0, 80, 60));
	EXPECT_CALL(leds, StaticSetBrightness(100));
	EXPECT_CALL(leds, RgbSetColor(120, 80, 0));
	EXPECT_CALL(leds, StaticSetBrightness(250));
	EXPECT_CALL(leds, RgbSetColor(30, 60, 0));
	EXPECT_CALL(leds, StaticSetBrightness(32));

	const ctrl_status_t states[] = {
		CTRL_STATUS_SYS_RECONFIG,
		CTRL_STATUS_SYS_IDLE,
		CTRL_STATUS_SYS_CONN_FAIL,
		CTRL_STATUS_SCAN_ONGOING,
		CTRL_STATUS_SCAN_RX,
		CTRL_STATUS_SYS_INIT,
	};
	for (ctrl_status_t state : states) {
		status_curr_set(state);
		EXPECT_EQ(status_curr_get(), state);
	}
}

TEST_F(StatusTest, SettingTheSameStatusIsANoOp) {
	EXPECT_CALL(leds, RgbSetColor(_, _, _)).Times(0);
	EXPECT_CALL(leds, StaticSetBrightness(_)).Times(0);
	status_curr_set(CTRL_STATUS_SYS_INIT);
	EXPECT_EQ(status_curr_get(), CTRL_STATUS_SYS_INIT);
}

TEST_F(StatusTest, RejectsOutOfRangeStatuses) {
	EXPECT_CALL(leds, RgbSetColor(_, _, _)).Times(0);
	EXPECT_CALL(leds, StaticSetBrightness(_)).Times(0);
	status_curr_set(static_cast<ctrl_status_t>(__CTRL_STATUS_COUNT));
	status_curr_set(static_cast<ctrl_status_t>(-1));
	EXPECT_EQ(status_curr_get(), CTRL_STATUS_SYS_INIT);
}

TEST_F(StatusTest, ScanRxNotifyOnlyFlashesFromScanStates) {
	EXPECT_CALL(leds, RgbSetColor(_, _, _)).Times(0);
	EXPECT_CALL(leds, StaticSetBrightness(_)).Times(0);
	status_scan_rx_notify();
	EXPECT_EQ(status_curr_get(), CTRL_STATUS_SYS_INIT);
}

TEST_F(StatusTest, ScanRxNotifyAndTimeoutTransitionBetweenScanStates) {
	EXPECT_CALL(leds, RgbSetColor(0, 80, 60));
	EXPECT_CALL(leds, StaticSetBrightness(100));
	status_curr_set(CTRL_STATUS_SCAN_ONGOING);

	{
		InSequence sequence;
		EXPECT_CALL(leds, RgbSetColor(120, 80, 0));
		EXPECT_CALL(leds, StaticSetBrightness(250));
		EXPECT_CALL(leds, RgbSetColor(0, 80, 60));
		EXPECT_CALL(leds, StaticSetBrightness(100));
		status_scan_rx_notify();
		EXPECT_EQ(status_curr_get(), CTRL_STATUS_SCAN_RX);
		status_scan_rx_notify();
		EXPECT_EQ(status_curr_get(), CTRL_STATUS_SCAN_RX);
		status_scan_rx_timeout();
		EXPECT_EQ(status_curr_get(), CTRL_STATUS_SCAN_ONGOING);
	}

	EXPECT_CALL(leds, RgbSetColor(_, _, _)).Times(0);
	EXPECT_CALL(leds, StaticSetBrightness(_)).Times(0);
	status_scan_rx_timeout();
	EXPECT_EQ(status_curr_get(), CTRL_STATUS_SCAN_ONGOING);
}

TEST_F(StatusTest, ScanRxTimeoutIgnoresNonScanStates) {
	EXPECT_CALL(leds, RgbSetColor(_, _, _)).Times(0);
	EXPECT_CALL(leds, StaticSetBrightness(_)).Times(0);
	status_scan_rx_timeout();
	EXPECT_EQ(status_curr_get(), CTRL_STATUS_SYS_INIT);
}

}  // namespace
