#include "esp_idf_mock.h"

#include <cstring>

extern "C" {
#include <esp_cpu.h>
#include <esp_err.h>
#include <esp_private/esp_clk.h>
#include <esp_random.h>
#include <esp_rom_sys.h>
#include <esp_timer.h>
}

MockEspIdf& EspIdfMock() {
	static ::testing::NiceMock<MockEspIdf> mock;
	return mock;
}

extern "C" void esp_fill_random(void* buf, size_t len) {
	EspIdfMock().FillRandom(buf, len);
}

extern "C" uint32_t esp_random(void) {
	uint32_t value = 0;
	esp_fill_random(&value, sizeof(value));
	return value;
}

extern "C" int esp_clk_cpu_freq(void) {
	return EspIdfMock().ClkCpuFreq();
}

extern "C" uint32_t esp_cpu_get_cycle_count(void) {
	return EspIdfMock().CpuGetCycleCount();
}

extern "C" void esp_rom_delay_us(uint32_t microseconds) {
	EspIdfMock().RomDelayUs(microseconds);
}

extern "C" int64_t esp_timer_get_time(void) {
	return EspIdfMock().TimerGetTime();
}

extern "C" const char* esp_err_to_name(esp_err_t code) {
	switch (code) {
		case ESP_OK:
			return "ESP_OK";
		case ESP_ERR_NO_MEM:
			return "ESP_ERR_NO_MEM";
		case ESP_ERR_INVALID_ARG:
			return "ESP_ERR_INVALID_ARG";
		case ESP_ERR_INVALID_STATE:
			return "ESP_ERR_INVALID_STATE";
		case ESP_ERR_NVS_NOT_FOUND:
			return "ESP_ERR_NVS_NOT_FOUND";
		default:
			return "ESP_ERR_UNKNOWN";
	}
}
