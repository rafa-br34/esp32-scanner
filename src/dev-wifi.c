#include "dev-wifi.h"

#include <stdio.h>
#include <netif/ethernet.h>
#include <string.h>
#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <esp_system.h>
#include <esp_wifi.h>
#include <esp_event.h>
#include <esp_log.h>
#include <nvs_flash.h>


static size_t s_retry_num;
static size_t s_retry_max;
static EventGroupHandle_t s_wifi_event_group;

#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static void event_handler(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data) {
	if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
		esp_wifi_connect();
	}
	else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
		if (s_retry_num < s_retry_max) {
			esp_wifi_connect();
			s_retry_num++;
			ESP_LOGI(LOG_TAG, "Retrying to connect to the AP...");
		}
		else {
			xEventGroupSetBits(s_wifi_event_group, WIFI_FAIL_BIT);
		}
		ESP_LOGI(LOG_TAG, "Connection to AP failed");
	}
	else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
		ip_event_got_ip_t* event = (ip_event_got_ip_t*)event_data;
		ESP_LOGI(LOG_TAG, "Got IPv4: " IPSTR, IP2STR(&event->ip_info.ip));
		s_retry_num = 0;
		xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
bool wifi_init_sta(const char* wifi_ssid, const char* wifi_pass, size_t retries) {
	s_wifi_event_group = xEventGroupCreate();
	s_retry_num = 0;
	s_retry_max = retries;

	// 1. Initialize TCP/IP and event loop
	ESP_ERROR_CHECK(esp_netif_init());
	ESP_ERROR_CHECK(esp_event_loop_create_default());
	esp_netif_create_default_wifi_sta();

	// 2. Initialize Wi-Fi with default config
	wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
	ESP_ERROR_CHECK(esp_wifi_init(&cfg));

	// 3. Register event handlers
	esp_event_handler_instance_t instance_any_id;
	esp_event_handler_instance_t instance_got_ip;
	ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, &instance_any_id));
	ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL, &instance_got_ip));

	// 4. Configure STA credentials and mode
	wifi_config_t wifi_config = {
		.sta = {
			.threshold.authmode = WIFI_AUTH_WPA2_PSK,
		},
	};

	strlcpy(
		(char*)wifi_config.sta.ssid,
		wifi_ssid,
		sizeof(wifi_config.sta.ssid)
	);
	strlcpy(
		(char*)wifi_config.sta.password,
		wifi_pass,
		sizeof(wifi_config.sta.password)
	);

	ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
	ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));

	// 5. Start Wi-Fi
	ESP_ERROR_CHECK(esp_wifi_start());
	ESP_LOGI(LOG_TAG, "wifi_init_sta finished.");

	// Wait for connection or failure
	EventBits_t bits = xEventGroupWaitBits(
		s_wifi_event_group,
		WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
		pdFALSE,
		pdFALSE,
		portMAX_DELAY
	);

	if (bits & WIFI_CONNECTED_BIT) {
		ESP_LOGI(LOG_TAG, "Connected to AP SSID: %s", wifi_ssid);
		return true;
	}
	else if (bits & WIFI_FAIL_BIT) {
		ESP_LOGI(LOG_TAG, "Failed to connect to SSID %s after %d retries", wifi_ssid, s_retry_max);
		return false;
	}

	return false;
}