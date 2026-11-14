#include "dev-nvs.h"

#include <esp_log.h>
#include <esp_err.h>
#include <nvs_flash.h>


// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void nvs_init(void) {
	esp_err_t ret = nvs_flash_init();

	// A full or outdated partition cannot be mounted, so wipe it and remount.
	if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
		ESP_LOGW(LOG_TAG, "Erasing the NVS partition after %s", esp_err_to_name(ret));
		ESP_ERROR_CHECK(nvs_flash_erase());
		ret = nvs_flash_init();
	}

	ESP_ERROR_CHECK(ret);
	ESP_LOGI(LOG_TAG, "Initialized NVS");
}
