#include "common.h"

#include <stdio.h>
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

	/*
	ip4_addr_t tcp_target_addr;
	if (!ip4addr_aton(TCP_TARGET_IP, &tcp_target_addr))
		ESP_LOGE(LOG_TAG, "Invalid TCP target address %s", TCP_TARGET_IP);

	const ipv4_addr_t tcp_src_addr = {.u32 = ip_info.ip.addr};
	const ipv4_addr_t tcp_dst_addr = {.u32 = tcp_target_addr.addr};

	while (true) {
		ESP_LOGI("ESPSCAN", "Begin burst");
		led_rgb_set_color(16, 0, 0);
		for (size_t i = 0; i < 1024 * 8; i++) {
			//send_raw_frame_via_lwip_pbuf(dest_mac, payload, total_len);
			send_tcp_frame(tcp_src_addr, tcp_dst_addr);
		}

		ESP_LOGI("ESPSCAN", "Cooldown");
		led_rgb_set_color(16, 32, 0);
		vTaskDelay(pdMS_TO_TICKS(1000 * 5));
	}
	*/
}
