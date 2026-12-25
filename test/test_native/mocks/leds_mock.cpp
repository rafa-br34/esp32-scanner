#include "leds_mock.h"

MockLeds& LedsMock() {
	static ::testing::NiceMock<MockLeds> mock;
	return mock;
}

extern "C" void led_rgb_set_color(uint8_t red, uint8_t green, uint8_t blue) {
	LedsMock().RgbSetColor(red, green, blue);
}

extern "C" void led_static_set_brightness(uint8_t brightness) {
	LedsMock().StaticSetBrightness(brightness);
}
