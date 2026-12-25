#include "common.h"

#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <lwip/opt.h>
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
#include "ctrl-status.h"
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

	status_curr_set(CTRL_STATUS_SYS_RECONFIG);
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

static bool comms_host_is_valid(const char* text) {
	unsigned char storage[16];

	if (text == NULL)
		return false;

	if (inet_pton(AF_INET, text, storage) == 1)
		return true;

#if LWIP_IPV6
	if (inet_pton(AF_INET6, text, storage) == 1)
		return true;
#endif

	return false;
}

static bool comms_port_is_valid(const char* text) {
	if (text == NULL || text[0] == '\0')
		return false;

	unsigned long port = 0;

	for (const char* cursor = text; *cursor != '\0'; cursor++) {
		if (*cursor < '0' || *cursor > '9')
			return false;

		port = (port * 10) + (unsigned long)(*cursor - '0');

		if (port > 65535)
			return false;
	}

	return port >= 1;
}

static bool comms_key_is_valid(const char* text) {
	if (text == NULL || strlen(text) != (ENCAP_KEY_SIZE * 2))
		return false;

	for (size_t idx = 0; idx < ENCAP_KEY_SIZE * 2; idx++) {
		if (hex_nibble(text[idx]) < 0)
			return false;
	}

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static char* prompt_valid_config_str(cfg_kv_list_t key, bool (*is_valid)(const char*)) {
	const char* key_name = configs_kv_name(key);

	while (true) {
		char* value = prompt_config_str(key);
		if (value == NULL)
			return NULL;

		if (is_valid(value))
			return value;

		ESP_LOGE(LOG_TAG, "Invalid value for %s, please try again", key_name);
		configs_free(value);
	}
}

// Gets a required config value, prompting over UART until a valid value is
// stored. Used for the initial setup of the control channel settings.
// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static char* config_required_prompt(cfg_kv_list_t key, bool (*is_valid)(const char*)) {
	const char* key_name = configs_kv_name(key);
	char* value = configs_str_get(key);

	if (value != NULL) {
		if (is_valid(value))
			return value;

		ESP_LOGE(LOG_TAG, "Stored %s is invalid, please set it again", key_name);
		configs_free(value);
	}
	else {
		ESP_LOGW(LOG_TAG, "%s is not configured, please set it over UART", key_name);
	}

	return prompt_valid_config_str(key, is_valid);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static void reconfigure_config_menu(void) {
	char choice[16];
	status_curr_set(CTRL_STATUS_SYS_RECONFIG);

	for (;;) {
		uart_printf(
			"\nReconfigure:\n"
			"  1) Wi-Fi SSID\n"
			"  2) Wi-Fi password\n"
			"  3) Control host address\n"
			"  4) Control host port\n"
			"  5) Pre-shared key\n"
			"  6) All\n"
			"  0) Done\n"
			"Choice: "
		);

		if (uart_read_line_echo(choice, sizeof(choice), 240 * 1000) == 0)
			return;

		const char selected = choice[0];

		if (selected == '0')
			return;

		if (selected == '1' || selected == '6') {
			char* value = prompt_config_str(CFG_KV_LIST_HOST_WIFI_SSID);
			configs_free(value);
		}
		if (selected == '2' || selected == '6') {
			char* value = prompt_config_str(CFG_KV_LIST_HOST_WIFI_PASS);
			configs_free(value);
		}
		if (selected == '3' || selected == '6') {
			char* value = prompt_valid_config_str(CFG_KV_LIST_COMMS_HOST_ADDR, comms_host_is_valid);
			configs_free(value);
		}
		if (selected == '4' || selected == '6') {
			char* value = prompt_valid_config_str(CFG_KV_LIST_COMMS_HOST_PORT, comms_port_is_valid);
			configs_free(value);
		}
		if (selected == '5' || selected == '6') {
			char* value = prompt_valid_config_str(CFG_KV_LIST_COMMS_HOST_KEY, comms_key_is_valid);
			configs_free(value);
		}

		if (selected < '0' || selected > '6' || selected == '0')
			ESP_LOGE(LOG_TAG, "Invalid choice, enter 0..6");
	}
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
	status_curr_set(CTRL_STATUS_SYS_INIT);

	uart_init();
	nvs_init();

	xorwow_hw_rng_init(&g_xorwow_state);

	cfg_db_t* cfg_db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	if (configs_db_status(cfg_db) != CFG_DB_STATUS_OPEN) {
		ESP_LOGE(LOG_TAG, "Failed to open the configuration database");
		configs_db_close(cfg_db);
		return;
	}

	// Always allow the operator to reconfigure any NVS value, even when the
	// stored Wi-Fi settings are already valid. No answer means "continue".
	uart_printf("Would you like to change settings? [y/n]: ");
	const int reconfig = uart_prompt_yesno(10000);
	if (reconfig == 1)
		reconfigure_config_menu();
	else if (reconfig == -1)
		uart_printf("\n");

	char* host_wifi_ssid_str = config_str_or_prompt(CFG_KV_LIST_HOST_WIFI_SSID);
	char* host_wifi_pass_str = config_str_or_prompt(CFG_KV_LIST_HOST_WIFI_PASS);
	if (host_wifi_ssid_str == NULL || host_wifi_pass_str == NULL) {
		ESP_LOGE(LOG_TAG, "Unable to load Wi-Fi configuration");
		configs_free(host_wifi_ssid_str);
		configs_free(host_wifi_pass_str);
		configs_db_close(cfg_db);
		return;
	}

	status_curr_set(CTRL_STATUS_SYS_INIT);

	while (!wifi_init_sta(host_wifi_ssid_str, host_wifi_pass_str, 3)) {
		uart_printf("Would you like to change settings? [y/n]: ");
		int result = uart_prompt_yesno(10000);
		if (result == 1) {
			reconfigure_config_menu();

			configs_free(host_wifi_ssid_str);
			configs_free(host_wifi_pass_str);

			host_wifi_ssid_str = config_str_or_prompt(CFG_KV_LIST_HOST_WIFI_SSID);
			host_wifi_pass_str = config_str_or_prompt(CFG_KV_LIST_HOST_WIFI_PASS);
			if (host_wifi_ssid_str == NULL || host_wifi_pass_str == NULL)
				break;
			status_curr_set(CTRL_STATUS_SYS_INIT);
		}
		else if (result == 0)
			break;
	}

	// The control channel is the only scan path. Prompt for every missing or
	// invalid setting so a fresh device can be provisioned over UART.
	char* comms_host = config_required_prompt(CFG_KV_LIST_COMMS_HOST_ADDR, comms_host_is_valid);
	char* comms_port_text = config_required_prompt(CFG_KV_LIST_COMMS_HOST_PORT, comms_port_is_valid);
	char* comms_key_text = config_required_prompt(CFG_KV_LIST_COMMS_HOST_KEY, comms_key_is_valid);
	uint8_t comms_key[ENCAP_KEY_SIZE] = {0};
	uint16_t comms_port = 0;

	if (comms_host == NULL || comms_port_text == NULL || comms_key_text == NULL) {
		ESP_LOGE(LOG_TAG, "Unable to load control channel configuration");
		configs_free(comms_host);
		configs_free(comms_port_text);
		configs_free(comms_key_text);
		configs_free(host_wifi_ssid_str);
		configs_free(host_wifi_pass_str);
		configs_db_close(cfg_db);
		return;
	}

	comms_port = (uint16_t)strtoul(comms_port_text, NULL, 10);
	hex_decode(comms_key_text, comms_key, sizeof(comms_key));

	configs_db_close(cfg_db);

	configs_free(comms_port_text);
	configs_free(comms_key_text);

	configs_free(host_wifi_ssid_str);
	configs_free(host_wifi_pass_str);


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

	while (true)
		vTaskDelay(pdMS_TO_TICKS(10000));
}
