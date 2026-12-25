#ifndef ESP32_SCANNER_TEST_ESP_IDF_MOCK_H
#define ESP32_SCANNER_TEST_ESP_IDF_MOCK_H

#include <cstddef>
#include <cstdint>

#include <gmock/gmock.h>

class MockEspIdf {
public:
	MOCK_METHOD(void, FillRandom, (void* buffer, size_t size));
	MOCK_METHOD(int, ClkCpuFreq, ());
	MOCK_METHOD(uint32_t, CpuGetCycleCount, ());
	MOCK_METHOD(void, RomDelayUs, (uint32_t microseconds));
	MOCK_METHOD(int64_t, TimerGetTime, ());
};

MockEspIdf& EspIdfMock();

#endif
