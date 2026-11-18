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
#include "lwip/ip4_addr.h"
#include <esp_private/wifi.h>

const uint8_t ipv4_str[] = "E\000\001\034\000'\000\000>\021\367\311\300\250\000\310\300\250\001\310"
						   "\365\244\r\005\001\b\260\023"
						   "\a\001\002\003\004\005\006\a\b\t\n\v\f\r\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037 !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\177\200\201\202\203\204\205\206\207\210\211\212\213\214\215\216\217\220\221\222\223\224\225\226\227\230\231\232\233\234\235\236\237\240\241\242\243\244\245\246\247\250\251\252\253\254\255\256\257\260\261\262\263\264\265\266\267\270\271\272\273\274\275\276\277\300\301\302\303\304\305\306\307\310\311\312\313\314\315\316\317\320\321\322\323\324\325\326\327\330\331\332\333\334\335\336\337\340\341\342\343\344\345\346\347\350\351\352\353\354\355\356\357\360\361\362\363\364\365\366\367\370\371\372\373\374\375\376\377";


#include "esp_private/wifi.h"
#include "lwip/pbuf.h"
#include "lwip/def.h" // for PP_HTONS
#include "lwip/sockets.h"
#include "lwip/inet.h"

#define UDP_TARGET_IP   "192.168.1.200"
#define UDP_TARGET_PORT 3333
#define UDP_BURST_COUNT 8
#define UDP_PAYLOAD_LEN 256

#define TCP_TARGET_IP     "192.168.1.200"
#define TCP_FRAME_MIN_LEN 60 // Ethernet minimum without the FCS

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


void send_tcp_frame(ipv4_addr_t src_addr, ipv4_addr_t dst_addr) {
	const size_t headers_len = sizeof(eth_hdr_t) + sizeof(ipv4_hdr_t) + sizeof(tcp_hdr_t);
	// Ethernet's minimum frame is 60 bytes without the FCS, so pad short frames.
	const size_t frame_len = headers_len; //headers_len < TCP_FRAME_MIN_LEN ? TCP_FRAME_MIN_LEN : headers_len;

	struct pbuf* buf = pbuf_alloc(PBUF_RAW, frame_len, PBUF_RAM);
	if (buf == NULL) {
		ESP_LOGE("ESPSCAN", "pbuf_alloc failed");
		return;
	}

	memset(buf->payload, 0, frame_len);

	eth_hdr_t* eth_hdr = (eth_hdr_t*)(buf->payload);
	ipv4_hdr_t* ipv4_hdr = (ipv4_hdr_t*)(eth_hdr + 1);
	tcp_hdr_t* tcp_hdr = (tcp_hdr_t*)(ipv4_hdr + 1);

	// Ethernet
	eth_hdr->ether_type = PP_HTONS(ETHTYPE_IP);
	esp_wifi_get_mac(WIFI_IF_STA, (uint8_t*)&eth_hdr->src_mac);
	memmove(&eth_hdr->dst_mac, "h4!\037X\v", 6);

	// IPv4
	ipv4_hdr->ver_ihl = ipv4_encode_ver_ihl(4, sizeof(ipv4_hdr_t) / 4);
	ipv4_hdr->dscp_ecn = ipv4_encode_dscp_ecn(0, 0);
	ipv4_hdr->total_length = htons(sizeof(ipv4_hdr_t) + sizeof(tcp_hdr_t));
	ipv4_hdr->id = 0;
	ipv4_hdr->flags_frag = htons(ipv4_encode_flags_offset(2, 0));
	ipv4_hdr->ttl = 128;
	ipv4_hdr->protocol = 6; // TCP
	ipv4_hdr->checksum = 0;
	ipv4_hdr->src_addr = src_addr;
	ipv4_hdr->dst_addr = dst_addr;
	ipv4_hdr->checksum = internet_checksum_quick(ipv4_hdr, sizeof(ipv4_hdr_t));

	// TCP
	tcp_pseudo_hdr_t tcp_pseudo_hdr;

	tcp_pseudo_hdr.src_addr = ipv4_hdr->src_addr.u32;
	tcp_pseudo_hdr.dst_addr = ipv4_hdr->dst_addr.u32;
	tcp_pseudo_hdr.zero = 0;
	tcp_pseudo_hdr.proto = 6;
	tcp_pseudo_hdr.pkt_len = htons(sizeof(tcp_hdr_t));
	uint32_t checksum = internet_checksum_process(&tcp_pseudo_hdr, sizeof(tcp_pseudo_hdr), 0);

	tcp_hdr->src_port = htons(0x3621);
	tcp_hdr->dst_port = htons(0x6420);
	tcp_hdr->seq_num = htonl(0xABCD1234);
	tcp_hdr->ack_num = htonl(0x69670420);
	tcp_hdr->hdrsize_and_flags = htons(tcp_encode_offset_control(5, TCP_FG_SYN));
	tcp_hdr->window_size = htons(252);
	tcp_hdr->checksum = 0x0000;
	tcp_hdr->urgent_ptr = 0;

	checksum = internet_checksum_process(tcp_hdr, sizeof(tcp_hdr_t), checksum);
	tcp_hdr->checksum = internet_checksum_finalize(checksum);

	size_t attempts = 0;
retry:
	attempts++;
	esp_err_t err = esp_wifi_internal_tx(WIFI_IF_STA, buf->payload, buf->len);

	if (err == ESP_ERR_NO_MEM && attempts < 8) {
		vTaskDelay(2);
		goto retry;
	}
	else if (err == ESP_ERR_WIFI_STATE) {
		return;
	}
	else if (err != ESP_OK) {
		ESP_LOGE("ESPSCAN", "esp_wifi_internal_tx failed: %s", esp_err_to_name(err));
	}

	if (attempts > 1)
		ESP_LOGI("ESPSCAN", "esp_wifi_internal_tx worked after %u attempts", attempts);

	pbuf_free(buf);
}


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
	led_rgb_set_color(64, 16, 0);
	led_static_set_state(128);

	uart_init();
	nvs_init();


	esp_fill_random();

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

	esp_netif_ip_info_t ip_info;
	ESP_ERROR_CHECK(esp_netif_get_ip_info(curr_netif, &ip_info));

	/* Take over the STA L2 receive path: from here on the driver calls our
	 * hook instead of handing frames straight to lwIP. */
	scan_l2_hook_init();

	ip4_addr_t tcp_target_addr;
	if (!ip4addr_aton(TCP_TARGET_IP, &tcp_target_addr))
		ESP_LOGE("ESPSCAN", "Invalid TCP target address %s", TCP_TARGET_IP);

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
}
