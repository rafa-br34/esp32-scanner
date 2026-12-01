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

#include "comms-protocol.h"
#include "crypto-internet-checksum.h"
#include "crypto-xorshift.h"
#include "dev-led.h"
#include "dev-nvs.h"
#include "dev-wifi.h"
#include "dev-uart.h"
#include "main-scan.h"
#include "stack-ethernet.h"
#include "stack-tcp.h"
#include "stack-ip.h"

// @todo We can do better than this
char* nvs_param_cfg_str(nvs_handle_t nvs_ptr, const char* str_name, size_t* str_size, size_t max_size) {
	char* new_str = malloc(max_size + 1);

	if (new_str == NULL) {
		ESP_LOGE(LOG_TAG, "No memory to prompt for %s", str_name);
		return NULL;
	}

	uart_printf("Set %s: ", str_name);

	const size_t length = uart_read_line_echo(new_str, max_size + 1, 0);
	*str_size = length + 1;

	esp_err_t err = nvs_set_str(nvs_ptr, str_name, new_str);
	if (err != ESP_OK)
		ESP_LOGE(LOG_TAG, "Failed to write %s with reason %s", str_name, esp_err_to_name(err));

	return new_str;
}

char* nvs_param_str(nvs_handle_t nvs_ptr, const char* str_name, size_t* str_size, size_t max_size) {
	size_t str_len;

	esp_err_t err = nvs_get_str(nvs_ptr, str_name, NULL, &str_len);

	if (err != ESP_OK) {
		ESP_LOGW(LOG_TAG, "Failed to read %s with reason %s", str_name, esp_err_to_name(err));
		return nvs_param_cfg_str(nvs_ptr, str_name, str_size, max_size);
	}

	char* str_val = malloc(str_len);

	if (str_val == NULL) {
		ESP_LOGE(LOG_TAG, "No memory to read %s", str_name);
		return NULL;
	}

	ESP_ERROR_CHECK(nvs_get_str(nvs_ptr, str_name, str_val, &str_len));
	*str_size = str_len;

	return str_val;
}

// Reads a string without prompting for it: the control channel is optional, so a
// missing key means "not provisioned", not "ask the operator over UART".
static bool nvs_param_read_str(nvs_handle_t nvs_ptr, const char* str_name, char* buffer, size_t buffer_size) {
	size_t length = buffer_size;

	return nvs_get_str(nvs_ptr, str_name, buffer, &length) == ESP_OK;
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


void app_main(void) {
	led_init();
	led_rgb_set_color(led_scale_rgb(32, 32, 0));
	led_static_set_state(128);

	uart_init();
	nvs_init();

	xorwow_hw_rng_init(&g_xorwow_state);

	nvs_handle_t nvs_pointer;
	esp_err_t err = nvs_open("espscan", NVS_READWRITE, &nvs_pointer);
	if (err != ESP_OK)
		ESP_LOGE(LOG_TAG, "Error (%s) opening NVS handle", esp_err_to_name(err));


	size_t host_wifi_ssid_len;
	char* host_wifi_ssid_str = nvs_param_str(
		nvs_pointer,
		"host_wifi_ssid",
		&host_wifi_ssid_len,
		32 - 1
	);

	size_t host_wifi_pass_len;
	char* host_wifi_pass_str = nvs_param_str(
		nvs_pointer,
		"host_wifi_pass",
		&host_wifi_pass_len,
		64 - 1
	);

	while (!wifi_init_sta(host_wifi_ssid_str, host_wifi_pass_str, 3)) {
		uart_printf("Would you like to reset Wi-Fi configs? y/n: ");
		if (uart_prompt_yesno(10000)) {
			free(host_wifi_ssid_str);
			free(host_wifi_pass_str);

			host_wifi_ssid_str = nvs_param_cfg_str(nvs_pointer, "host_wifi_ssid", &host_wifi_ssid_len, 32 - 1);
			host_wifi_pass_str = nvs_param_cfg_str(nvs_pointer, "host_wifi_pass", &host_wifi_pass_len, 64 - 1);
		}
		else
			break;
	}
	nvs_commit(nvs_pointer);

	// The control channel is optional: without a provisioned host/port/key the
	// firmware keeps the hardcoded development scan. Fail closed on a partial
	// configuration rather than silently running unencrypted.
	bool comms_configured = false;
	bool control_channel = false;
	char comms_host[64] = {0};
	char comms_port_text[8] = {0};
	char comms_key_curr_text[(PROTOCOL_KEY_SIZE * 2) + 1] = {0};
	char comms_key_next_text[(PROTOCOL_KEY_SIZE * 2) + 1] = {0};
	uint8_t comms_key_curr[PROTOCOL_KEY_SIZE] = {0};
	uint8_t comms_key_next[PROTOCOL_KEY_SIZE] = {0};
	uint16_t comms_port = 0;

	if (!nvs_param_read_str(nvs_pointer, "comms_host_addr", comms_host, sizeof(comms_host))) {
		ESP_LOGI(LOG_TAG, "No control channel provisioned, using the development scan");
	}
	else if (!nvs_param_read_str(nvs_pointer, "comms_host_port", comms_port_text, sizeof(comms_port_text))) {
		ESP_LOGE(LOG_TAG, "comms_host_addr is set but comms_host_port is not, control channel disabled");
	}
	else if (!nvs_param_read_str(nvs_pointer, "comms_key_curr", comms_key_curr_text, sizeof(comms_key_curr_text)) ||
			 !hex_decode(comms_key_curr_text, comms_key_curr, sizeof(comms_key_curr))) {
		ESP_LOGE(
			LOG_TAG,
			"comms_key_curr is missing or not %u hex characters, control channel disabled",
			(unsigned)(PROTOCOL_KEY_SIZE * 2)
		);
	}
	else {
		const unsigned long parsed_port = strtoul(comms_port_text, NULL, 10);

		if (parsed_port == 0 || parsed_port > 65535) {
			ESP_LOGE(LOG_TAG, "comms_host_port \"%s\" is not a port, control channel disabled", comms_port_text);
		}
		else {
			comms_port = (uint16_t)parsed_port;
			comms_configured = true;

			// Only present when a reboot interrupted a rekey handover, in which
			// case both keys have to be accepted until the host proves one
			if (nvs_param_read_str(nvs_pointer, "comms_key_next", comms_key_next_text, sizeof(comms_key_next_text)) &&
				!hex_decode(comms_key_next_text, comms_key_next, sizeof(comms_key_next))) {
				ESP_LOGW(
					LOG_TAG,
					"comms_key_next is not %u hex characters, ignoring it",
					(unsigned)(PROTOCOL_KEY_SIZE * 2)
				);
			}
		}
	}

	nvs_close(nvs_pointer);

	free(host_wifi_ssid_str);
	free(host_wifi_pass_str);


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

	if (comms_configured) {
		protocol_config_t protocol_config = {
			.host_addr = comms_host,
			.host_port = comms_port,
		};

		memcpy(protocol_config.key_curr, comms_key_curr, sizeof(protocol_config.key_curr));
		memcpy(protocol_config.key_next, comms_key_next, sizeof(protocol_config.key_next));

		// From here on the host decides what gets scanned: ranges arrive in a
		// ScanRequest, results leave in ScanResponse, and ScanStop ends it.
		control_channel = protocol_init(&protocol_config);

		if (!control_channel)
			ESP_LOGE(LOG_TAG, "Control channel failed to start, falling back to the development scan");
	}

	if (control_channel) {
		for (;;)
			vTaskDelay(pdMS_TO_TICKS(10000));
	}

	// Development scan: fixed ranges, no control channel
	port_range_spec_t port_ranges[] = {
		//{.first = 22, .last = 22},
		//{.first = 80, .last = 80},
		{.first = 631, .last = 631},
	};
	port_range_init(&scan->port_range, port_ranges, sizeof(port_ranges) / sizeof(port_range_spec_t));

	ipv4range_spec_t ipv4_ranges[] = {
		{.first = IPV4_LITERAL_TO_U32(41, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(41, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(42, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(42, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(43, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(43, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(44, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(44, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(45, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(45, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(46, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(46, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(47, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(47, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(48, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(48, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(49, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(49, 255, 255, 255)},
		{.first = IPV4_LITERAL_TO_U32(50, 0, 0, 0), .last = IPV4_LITERAL_TO_U32(50, 255, 255, 255)},
	};
	ipv4range_init(&scan->ip_range.v4, ipv4_ranges, sizeof(ipv4_ranges) / sizeof(ipv4range_spec_t));

	scanner_start();
	while (scan_running())
		vTaskDelay(pdMS_TO_TICKS(10000));
}
