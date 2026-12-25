#ifndef ESP32_SCANNER_TEST_NVS_MOCK_H
#define ESP32_SCANNER_TEST_NVS_MOCK_H

#include <cstddef>
#include <cstdint>

#include <gmock/gmock.h>

#include "esp_err.h"
#include "nvs.h"

class MockNvs {
public:
	MOCK_METHOD(esp_err_t, Open, (const char* name, nvs_open_mode_t mode, nvs_handle_t* handle));
	MOCK_METHOD(void, Close, (nvs_handle_t handle));
	MOCK_METHOD(esp_err_t, GetStr, (nvs_handle_t handle, const char* key, char* value, size_t* length));
	MOCK_METHOD(esp_err_t, SetStr, (nvs_handle_t handle, const char* key, const char* value));
	MOCK_METHOD(esp_err_t, Commit, (nvs_handle_t handle));
	MOCK_METHOD(esp_err_t, EraseKey, (nvs_handle_t handle, const char* key));
};

MockNvs& NvsMock();

#endif
