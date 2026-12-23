#include "common.h"

#include <stdio.h>
#include <stdlib.h>
#include <netif/ethernet.h>
#include <string.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/event_groups.h>
#include <esp_system.h>
#include <esp_wifi.h>
#include <esp_event.h>
#include <esp_log.h>

#include "crypto-internet-checksum.h"
#include "crypto-xorshift.h"
#include "ctrl-config.h"
#include "dev-led.h"
#include "dev-nvs.h"
#include "dev-wifi.h"
#include "dev-uart.h"
#include "main-control-loop.h"
#include "main-scan.h"
#include "stack-ethernet.h"
#include "stack-tcp.h"
#include "stack-ip.h"

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static char* prompt_config_str(cfg_kv_list_t key) {
	const char* key_name = configs_kv_name(key);
	size_t max_size = 0;

	if (key_name == NULL || !configs_str_limits(key, NULL, &max_size)) {
		ESP_LOGE(LOG_TAG, "Invalid string config key %d", (int)key);
		return NULL;
	}

	char* new_str = calloc(max_size + 1, 1);
	if (new_str == NULL) {
		ESP_LOGE(LOG_TAG, "No memory to prompt for %s", key_name);
		return NULL;
	}

	uart_printf("Set %s: ", key_name);
	uart_read_line_echo(new_str, max_size + 1, 0);

	if (!configs_str_set(key, new_str))
		ESP_LOGE(LOG_TAG, "Failed to write %s", key_name);

	return new_str;
}

static char* config_str_or_prompt(cfg_kv_list_t key) {
	char* value = configs_str_get(key);
	if (value != NULL)
		return value;

	// The Wi-Fi credentials are mandatory, so a missing key is asked for over
	// UART just like before.
	return prompt_config_str(key);
}

static int hex_nibble(char digit) {
	if (digit >= '0' && digit <= '9')
		return digit - '0';
	if (digit >= 'a' && digit <= 'f')
		return digit - 'a' + 10;
	if (digit >= 'A' && digit <= 'F')
		return digit - 'A' + 10;

	return -1;
}

static bool hex_decode(const char* text, uint8_t* data, size_t data_size) {
	if (text == NULL || data == NULL || strlen(text) != (data_size * 2))
		return false;

	for (size_t idx = 0; idx < data_size; idx++) {
		const int high = hex_nibble(text[idx * 2]);
		const int low = hex_nibble(text[(idx * 2) + 1]);

		if (high < 0 || low < 0)
			return false;

		data[idx] = (uint8_t)((high << 4) | low);
	}

	return true;
}


// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
void app_main(void) {
	led_init();
	led_rgb_set_color(led_scale_rgb(32, 32, 0));
	led_static_set_state(128);

	uart_init();
	nvs_init();

	xorwow_hw_rng_init(&g_xorwow_state);

	cfg_db_t* cfg_db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	if (configs_db_status(cfg_db) != CFG_DB_STATUS_OPEN) {
		ESP_LOGE(LOG_TAG, "Failed to open the configuration database");
		configs_db_close(cfg_db);
		return;
	}

	char* host_wifi_ssid_str = config_str_or_prompt(CFG_KV_LIST_HOST_WIFI_SSID);
	char* host_wifi_pass_str = config_str_or_prompt(CFG_KV_LIST_HOST_WIFI_PASS);
	if (host_wifi_ssid_str == NULL || host_wifi_pass_str == NULL) {
		ESP_LOGE(LOG_TAG, "Unable to load Wi-Fi configuration");
		configs_free(host_wifi_ssid_str);
		configs_free(host_wifi_pass_str);
		configs_db_close(cfg_db);
		return;
	}

	while (!wifi_init_sta(host_wifi_ssid_str, host_wifi_pass_str, 3)) {
		uart_printf("Would you like to reset Wi-Fi configs? y/n: ");
		int result = uart_prompt_yesno(10000);
		if (result == 1) {
			configs_free(host_wifi_ssid_str);
			configs_free(host_wifi_pass_str);

			host_wifi_ssid_str = prompt_config_str(CFG_KV_LIST_HOST_WIFI_SSID);
			host_wifi_pass_str = prompt_config_str(CFG_KV_LIST_HOST_WIFI_PASS);
			if (host_wifi_ssid_str == NULL || host_wifi_pass_str == NULL)
				break;
		}
		else if (result == 0)
			break;
	}

	// The control channel is the only scan path. Fail closed on a missing or
	// partial configuration rather than silently running unencrypted.
	bool comms_configured = false;
	char* comms_host = NULL;
	char* comms_port_text = NULL;
	char* comms_key_text = NULL;
	uint8_t comms_key[ENCAP_KEY_SIZE] = {0};
	uint16_t comms_port = 0;

	comms_host = configs_str_get(CFG_KV_LIST_COMMS_HOST_ADDR);
	if (comms_host == NULL) {
		ESP_LOGE(LOG_TAG, "No control channel provisioned");
	}
	else if ((comms_port_text = configs_str_get(CFG_KV_LIST_COMMS_HOST_PORT)) == NULL) {
		ESP_LOGE(
			LOG_TAG,
			"%s is set but %s is not, control channel disabled",
			configs_kv_name(CFG_KV_LIST_COMMS_HOST_ADDR),
			configs_kv_name(CFG_KV_LIST_COMMS_HOST_PORT)
		);
	}
	else if ((comms_key_text = configs_str_get(CFG_KV_LIST_COMMS_HOST_KEY)) == NULL ||
			 !hex_decode(comms_key_text, comms_key, sizeof(comms_key))) {
		ESP_LOGE(
			LOG_TAG,
			"%s is missing or not %u hex characters, control channel disabled",
			configs_kv_name(CFG_KV_LIST_COMMS_HOST_KEY),
			(unsigned)(ENCAP_KEY_SIZE * 2)
		);
	}
	else {
		const unsigned long parsed_port = strtoul(comms_port_text, NULL, 10);

		if (parsed_port == 0 || parsed_port > 65535) {
			ESP_LOGE(
				LOG_TAG,
				"%s \"%s\" is not a port, control channel disabled",
				configs_kv_name(CFG_KV_LIST_COMMS_HOST_PORT),
				comms_port_text
			);
		}
		else {
			comms_port = (uint16_t)parsed_port;
			comms_configured = true;
		}
	}

	configs_db_close(cfg_db);

	configs_free(comms_port_text);
	configs_free(comms_key_text);

	configs_free(host_wifi_ssid_str);
	configs_free(host_wifi_pass_str);

	if (!comms_configured) {
		ESP_LOGE(LOG_TAG, "Control channel is not configured, refusing to start a standalone scan");
		configs_free(comms_host);
		return;
	}


	esp_netif_t* curr_netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
	if (curr_netif == NULL) {
		ESP_LOGE(LOG_TAG, "Failed to get Wi-Fi STA netif handle");
		return;
	}

	esp_netif_ip_info_t ip_info;
	ESP_ERROR_CHECK(esp_netif_get_ip_info(curr_netif, &ip_info));

	// Take over the STA L2 receive path
	scan_l2_hook_init();

	scan_state_t* scan = scan_get();

	wifi_get_src_mac(&scan->eth_src);
	wifi_get_dst_mac(&scan->eth_dst);
	scan->ip_src.v4 = wifi_get_src_ipv4();

	comms_channel_config_t channel_config = {
		.host_addr = comms_host,
		.host_port = comms_port,
	};

	memcpy(channel_config.key, comms_key, sizeof(channel_config.key)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

	// The host decides what gets scanned: ranges arrive in a ScanRequest,
	// results leave in ScanResponse, and ScanCancel ends it. comms_open() copies
	// everything it needs; the control loop owns the channel from here on.
	const bool control_loop = control_loop_start(&channel_config);

	configs_free(comms_host);

	if (!control_loop) {
		ESP_LOGE(LOG_TAG, "Control loop failed to start");
		return;
	}

	for (;;)
		vTaskDelay(pdMS_TO_TICKS(10000));
}
