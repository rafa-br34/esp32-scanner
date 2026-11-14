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

#include "dev-led.h"
#include "dev-nvs.h"
#include "dev-wifi.h"
#include "dev-uart.h"


#include "lwip/opt.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/etharp.h"
#include <string.h>

/* Custom EtherType (e.g., 0x88B5 for experimental/local use) */
#define CUSTOM_ETHERTYPE 0x0800
#define BURST_COUNT      16


#include "lwip/tcpip.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include <esp_private/wifi.h>

const uint8_t ipv4_str[] = "E\000\001\034\000'\000\000>\021\367\311\300\250\000\310\300\250\001\310"
						   "\365\244\r\005\001\b\260\023"
						   "\a\001\002\003\004\005\006\a\b\t\n\v\f\r\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037 !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\177\200\201\202\203\204\205\206\207\210\211\212\213\214\215\216\217\220\221\222\223\224\225\226\227\230\231\232\233\234\235\236\237\240\241\242\243\244\245\246\247\250\251\252\253\254\255\256\257\260\261\262\263\264\265\266\267\270\271\272\273\274\275\276\277\300\301\302\303\304\305\306\307\310\311\312\313\314\315\316\317\320\321\322\323\324\325\326\327\330\331\332\333\334\335\336\337\340\341\342\343\344\345\346\347\350\351\352\353\354\355\356\357\360\361\362\363\364\365\366\367\370\371\372\373\374\375\376\377";


#include "esp_private/wifi.h"
#include "lwip/pbuf.h"
#include "lwip/def.h" // for PP_HTONS
#include "lwip/sockets.h"
#include "lwip/inet.h"

#define UDP_TARGET_IP   "192.168.1.200" // ← Replace with your PC's IP
#define UDP_TARGET_PORT 3333
#define UDP_BURST_COUNT 8
#define UDP_PAYLOAD_LEN 256

void send_raw_frame_via_lwip_pbuf(const uint8_t* dest_mac, const uint8_t* payload, uint16_t payload_len) {
	// 1. Calculate total Ethernet frame length (14-byte header + payload)
	uint16_t total_len = sizeof(struct eth_hdr) + payload_len;

	// 2. Allocate a SINGLE, contiguous pbuf in RAM.
	//    PBUF_RAM ensures the payload is one contiguous block, exactly what
	//    the "real source" does when it needs to flatten a chain.
	struct pbuf* p = pbuf_alloc(PBUF_RAW, total_len, PBUF_RAM);
	if (p == NULL) {
		ESP_LOGE("ESPSCAN", "pbuf_alloc failed");
		return;
	}

	// 3. Build the complete Ethernet II frame inside the pbuf's payload.
	struct eth_hdr* ethhdr = (struct eth_hdr*)p->payload;

	// Destination MAC (your custom MAC)
	SMEMCPY(&ethhdr->dest, dest_mac, ETH_HWADDR_LEN);

	// Source MAC (use the STA's actual MAC for best compatibility)
	uint8_t sta_mac[6];
	esp_wifi_get_mac(WIFI_IF_STA, sta_mac);
	SMEMCPY(&ethhdr->src, sta_mac, ETH_HWADDR_LEN);

	// EtherType (custom, in network byte order)
	ethhdr->type = PP_HTONS(0x0800);

	// Copy your custom payload right after the header
	uint8_t* frame_payload = (uint8_t*)p->payload + sizeof(struct eth_hdr);
	memcpy(frame_payload, payload, payload_len);

	// 4. Call the internal TX function exactly as low_level_output does.
	//    It expects the pointer to the contiguous Ethernet frame and its length.
	size_t attempts = 0;
retry:
	attempts++;
	esp_err_t err = esp_wifi_internal_tx(WIFI_IF_STA, p->payload, p->len);

	if (err == ESP_ERR_NO_MEM && attempts < 8) {
		vTaskDelay(1);
		goto retry;
	}
	else if (err != ESP_OK) {
		ESP_LOGE("ESPSCAN", "esp_wifi_internal_tx failed: %s", esp_err_to_name(err));
	}

	if (attempts > 1)
		ESP_LOGI("ESPSCAN", "esp_wifi_internal_tx worked after %u attempts", attempts);


	// 5. Free the pbuf. esp_wifi_internal_tx makes a copy, so this is safe.
	pbuf_free(p);
}

void send_udp_burst(void) {
	static int sock = -1;
	static struct sockaddr_in dest_addr;

	// --- One-time socket setup ---
	if (sock < 0) {
		sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
		if (sock < 0) {
			ESP_LOGE("ESPSCAN", "UDP socket create failed: errno %d", errno);
			return;
		}

		memset(&dest_addr, 0, sizeof(dest_addr));
		dest_addr.sin_family = AF_INET;
		dest_addr.sin_port = htons(UDP_TARGET_PORT);
		inet_pton(AF_INET, UDP_TARGET_IP, &dest_addr.sin_addr);
	}

	// --- Payload ---
	uint8_t payload[UDP_PAYLOAD_LEN];
	for (int i = 0; i < UDP_PAYLOAD_LEN; i++) {
		payload[i] = (uint8_t)(i & 0xFF);
	}

	// --- Burst ---
	for (int i = 0; i < UDP_BURST_COUNT; i++) {
		payload[0] = (uint8_t)i; // sequence marker

		int sent = sendto(sock, payload, UDP_PAYLOAD_LEN, 0, (struct sockaddr*)&dest_addr, sizeof(dest_addr));

		if (sent < 0) {
			if (errno == ENOMEM || errno == ENOBUFS) {
				// TX buffers full — yield briefly and retry once.
				vTaskDelay(pdMS_TO_TICKS(2));
				sent = sendto(sock, payload, UDP_PAYLOAD_LEN, 0, (struct sockaddr*)&dest_addr, sizeof(dest_addr));
			}

			if (sent < 0) {
				ESP_LOGE("ESPSCAN", "UDP send failed (seq %d): errno %d", i, errno);
				// Don't hammer the stack if it's persistently full.
				break;
			}
		}
	}
}

#define UART_PROMPT_TIMEOUT_MS 0 // 0 waits for input for as long as it takes


char* nvs_param_cfg_str(nvs_handle_t nvs_ptr, const char* str_name, size_t* str_size, size_t max_size) {
	char* new_str = malloc(max_size + 1);

	if (new_str == NULL) {
		ESP_LOGE(LOG_TAG, "No memory to prompt for %s", str_name);
		return NULL;
	}

	uart_printf("Set %s: ", str_name);

	const size_t length = uart_read_line_echo(new_str, max_size + 1, UART_PROMPT_TIMEOUT_MS);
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
	uart_init();

	led_init();
	led_set_color(64, 16, 0);

	nvs_init();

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
		ESP_LOGE("ESPSCAN", "Failed to get Wi-Fi STA netif handle");
		return;
	}

	const uint8_t* dest_mac = (const uint8_t*)"h4!\037X\v";
	const uint16_t total_len = sizeof(struct eth_hdr) + sizeof(ipv4_str);

	// Buffer for one frame. Using a static buffer is fine here because
	// esp_wifi_internal_tx copies the data.
	static uint8_t frame_buffer[sizeof(struct eth_hdr) + sizeof(ipv4_str)] __attribute__((aligned(4)));
	struct eth_hdr* eth_hdr = (struct eth_hdr*)frame_buffer;

	// --- Build the Frame Once ---
	SMEMCPY(&eth_hdr->dest, dest_mac, ETH_HWADDR_LEN);
	// Use the STA MAC address. You can also get this via esp_wifi_get_mac().
	// For a quick test, using a broadcast source or a dummy MAC is often acceptable,
	// but providing the real STA MAC is safer.
	uint8_t sta_mac[6];
	esp_wifi_get_mac(WIFI_IF_STA, sta_mac);
	SMEMCPY(&eth_hdr->src, sta_mac, ETH_HWADDR_LEN);

	eth_hdr->type = PP_HTONS(CUSTOM_ETHERTYPE);

	// Fill payload with a recognizable pattern
	uint8_t* payload = frame_buffer + sizeof(struct eth_hdr);
	SMEMCPY(payload, ipv4_str, sizeof(ipv4_str));

	while (true) {
		ESP_LOGI("ESPSCAN", "Begin burst");
		led_set_color(16, 0, 0);
		for (size_t i = 0; i < 1024 * 8; i++) {
			//send_raw_ethernet_burst(dest_mac);
			send_raw_frame_via_lwip_pbuf(dest_mac, payload, total_len);
		}

		ESP_LOGI("ESPSCAN", "Cooldown");
		send_udp_burst();
		led_set_color(16, 32, 0);
		vTaskDelay(pdMS_TO_TICKS(1000 * 5));
	}
}
