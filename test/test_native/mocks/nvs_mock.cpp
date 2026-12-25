#include "nvs_mock.h"

MockNvs& NvsMock() {
	static ::testing::NiceMock<MockNvs> mock;
	return mock;
}

extern "C" esp_err_t nvs_open(const char* name, nvs_open_mode_t mode, nvs_handle_t* handle) {
	return NvsMock().Open(name, mode, handle);
}

extern "C" void nvs_close(nvs_handle_t handle) {
	NvsMock().Close(handle);
}

extern "C" esp_err_t nvs_get_str(nvs_handle_t handle, const char* key, char* value, size_t* length) {
	return NvsMock().GetStr(handle, key, value, length);
}

extern "C" esp_err_t nvs_set_str(nvs_handle_t handle, const char* key, const char* value) {
	return NvsMock().SetStr(handle, key, value);
}

extern "C" esp_err_t nvs_commit(nvs_handle_t handle) {
	return NvsMock().Commit(handle);
}

extern "C" esp_err_t nvs_erase_key(nvs_handle_t handle, const char* key) {
	return NvsMock().EraseKey(handle, key);
}
