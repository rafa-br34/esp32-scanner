#ifndef ESP32_SCANNER_TEST_LEDS_MOCK_H
#define ESP32_SCANNER_TEST_LEDS_MOCK_H

#include <cstdint>

#include <gmock/gmock.h>

class MockLeds {
public:
	MOCK_METHOD(void, RgbSetColor, (uint8_t red, uint8_t green, uint8_t blue));
	MOCK_METHOD(void, StaticSetBrightness, (uint8_t brightness));
};

MockLeds& LedsMock();

#endif
