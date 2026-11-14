#ifndef _INC_ESP32_SCANNER_WIFI
#define _INC_ESP32_SCANNER_WIFI

#include "common.h"

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/event_groups.h>

void wifi_init_sta(const char* wifi_ssid, const char* wifi_pass, size_t retries);

#endif