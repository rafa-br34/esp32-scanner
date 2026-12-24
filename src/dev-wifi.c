#include "dev-wifi.h"
#include "ctrl-status.h"

#include <string.h>
#include <stdio.h>

#include <netif/ethernet.h>
#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/task.h>
#include <esp_system.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <esp_event.h>
#include <esp_wifi.h>
#include <esp_mac.h>
#include <esp_log.h>

#include <lwip/etharp.h>
#include <lwip/netif.h>
#include <lwip/tcpip.h>

#include "stack-ethernet.h"
#include "stack-ip.h"

static ipv4_addr_t s_src_ipv4_addr;
static ipv4_addr_t s_dst_ipv4_addr;

static eth_addr_t s_src_mac_addr;
static eth_addr_t s_dst_mac_addr;

static size_t s_retry_num;
static size_t s_retry_max;
static EventGroupHandle_t s_wifi_event_group;
static bool s_wifi_ever_connected;
static esp_netif_t* s_sta_netif;
static bool s_wifi_initialized;
static bool s_wifi_started;

#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static void event_handler(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data) {
	if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
		esp_wifi_connect();
	}
	else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
		xEventGroupClearBits(s_wifi_event_group, WIFI_CONNECTED_BIT);

		if (s_wifi_ever_connected) {
			// A live scan should not permanently kill the control channel if
			// the AP disappears and comes back. Keep reconnecting forever once
			// the network has worked at least once.
			s_retry_num = 0;
			xEventGroupClearBits(s_wifi_event_group, WIFI_FAIL_BIT);
			status_curr_set(CTRL_STATUS_SYS_CONN_FAILED);
			ESP_LOGW(LOG_TAG, "Wi-Fi disconnected, reconnecting");
			const esp_err_t err = esp_wifi_connect();
			if (err != ESP_OK)
				ESP_LOGW(LOG_TAG, "esp_wifi_connect failed: %s", esp_err_to_name(err));
		}
		else if (s_retry_num < s_retry_max) {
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
		s_wifi_ever_connected = true;
		s_retry_num = 0;
		status_curr_set(CTRL_STATUS_SYS_INIT);
		xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static void collect_src_data(esp_netif_t* esp_netif) {
	esp_netif_ip_info_t ip_info;
	if (esp_netif_get_ip_info(esp_netif, &ip_info) != ESP_OK) {
		ESP_LOGE(LOG_TAG, "Failed to get IP info");
		return;
	}

	uint8_t mac[6];
	if (esp_netif_get_mac(esp_netif, mac) != ESP_OK) {
		ESP_LOGE(LOG_TAG, "Failed to get MAC");
		return;
	}

	ESP_LOGI(LOG_TAG, "Client MAC: " MACSTR, MAC2STR(mac));
	eth_addr_set(&s_src_mac_addr, mac);
	s_src_ipv4_addr.u32 = ip_info.ip.addr;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static bool collect_dst_data(esp_netif_t* esp_netif) {
	esp_netif_ip_info_t ip_info;
	if (esp_netif_get_ip_info(esp_netif, &ip_info) != ESP_OK) {
		ESP_LOGE(LOG_TAG, "Failed to get IP info");
		return false;
	}

	struct netif* lwip_netif = (struct netif*)esp_netif_get_netif_impl(esp_netif);
	if (lwip_netif == NULL) {
		ESP_LOGE(LOG_TAG, "Failed to get lwIP netif");
		return false;
	}

	struct eth_addr* eth_ret = NULL;
	const ip4_addr_t* ip_ret = NULL;

	LOCK_TCPIP_CORE();
	ssize_t arp_idx = etharp_find_addr(
		lwip_netif,
		(ip4_addr_t*)&ip_info.gw.addr,
		&eth_ret,
		&ip_ret
	);

	if (arp_idx >= 0 && eth_ret != NULL) {
		ESP_LOGI(LOG_TAG, "Gateway MAC: " MACSTR, MAC2STR(eth_ret->addr));
		eth_addr_set(&s_dst_mac_addr, eth_ret->addr);
		s_dst_ipv4_addr.u32 = ip_ret->addr;
		UNLOCK_TCPIP_CORE();
		return true;
	}

	// Nothing has routed yet, so the gateway is not in the ARP table: ask and let the caller retry
	etharp_request(lwip_netif, (ip4_addr_t*)&ip_info.gw.addr);
	UNLOCK_TCPIP_CORE();
	ESP_LOGD(LOG_TAG, "Gateway MAC not in ARP cache yet");
	return false;
}


// NOLINTNEXTLINE(readability-function-cognitive-complexity)
bool wifi_init_sta(const char* wifi_ssid, const char* wifi_pass, size_t retries) {
	if (!s_wifi_initialized) {
		s_wifi_event_group = xEventGroupCreate();
		if (s_wifi_event_group == NULL) {
			ESP_LOGE(LOG_TAG, "No memory for the Wi-Fi event group");
			return false;
		}

		// 1. Initialize TCP/IP and event loop once. The default event loop may
		// already exist if another component created it first.
		esp_err_t err = esp_netif_init();
		if (err != ESP_OK && err != ESP_ERR_INVALID_STATE)
			ESP_ERROR_CHECK(err);

		err = esp_event_loop_create_default();
		if (err != ESP_OK && err != ESP_ERR_INVALID_STATE)
			ESP_ERROR_CHECK(err);

		s_sta_netif = esp_netif_create_default_wifi_sta();
		if (s_sta_netif == NULL) {
			ESP_LOGE(LOG_TAG, "Unable to create the Wi-Fi STA netif");
			return false;
		}

		// 2. Initialize Wi-Fi with default config
		wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
		ESP_ERROR_CHECK(esp_wifi_init(&cfg));

		// 3. Register event handlers
		esp_event_handler_instance_t instance_any_id;
		esp_event_handler_instance_t instance_got_ip;
		ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, &instance_any_id));
		ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL, &instance_got_ip));

		s_wifi_initialized = true;
	}

	s_retry_num = 0;
	s_retry_max = retries;
	s_wifi_ever_connected = false;
	xEventGroupClearBits(s_wifi_event_group, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT);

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

	ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));

	// 5. Start Wi-Fi once. On credential retries the driver is already started
	// (and disconnected after the previous attempt), so reconnect with the new
	// config instead of initializing the event loop and Wi-Fi driver again.
	if (!s_wifi_started) {
		ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
		ESP_ERROR_CHECK(esp_wifi_start());
		s_wifi_started = true;
		const esp_err_t ps_err = esp_wifi_set_ps(WIFI_PS_NONE);
		if (ps_err != ESP_OK)
			ESP_LOGW(LOG_TAG, "Unable to disable Wi-Fi power save: %s", esp_err_to_name(ps_err));
		ESP_LOGI(LOG_TAG, "wifi_init_sta finished.");
	}
	else {
		esp_err_t err = esp_wifi_connect();
		if (err != ESP_OK) {
			ESP_LOGE(LOG_TAG, "Unable to reconnect with new Wi-Fi config: %s", esp_err_to_name(err));
			return false;
		}
	}

	// Wait for connection or failure
	EventBits_t bits = xEventGroupWaitBits(
		s_wifi_event_group,
		WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
		pdFALSE,
		pdFALSE,
		portMAX_DELAY
	);

	if (bits & WIFI_CONNECTED_BIT) {
		collect_src_data(s_sta_netif);

		// The gateway only enters the ARP table once something tried to route to it,
		// so kick a request and give the reply a moment to land
		bool have_gw = false;

		for (size_t arp_try = 0; arp_try < 20 && !have_gw; arp_try++) {
			have_gw = collect_dst_data(s_sta_netif);

			if (!have_gw)
				vTaskDelay(pdMS_TO_TICKS(100));
		}

		if (!have_gw)
			ESP_LOGW(LOG_TAG, "Gateway MAC unresolved, scan frames will never leave the AP");

		ESP_LOGI(LOG_TAG, "Connected to AP SSID: %s", wifi_ssid);
		return true;
	}
	else if (bits & WIFI_FAIL_BIT) {
		ESP_LOGI(LOG_TAG, "Failed to connect to SSID %s after %d retries", wifi_ssid, s_retry_max);
		status_curr_set(CTRL_STATUS_SYS_CONN_FAILED);
		return false;
	}

	status_curr_set(CTRL_STATUS_SYS_CONN_FAILED);
	return false;
}

void wifi_get_src_mac(eth_addr_t* mac_addr) {
	eth_addr_set(mac_addr, &s_src_mac_addr);
}

void wifi_get_dst_mac(eth_addr_t* mac_addr) {
	eth_addr_set(mac_addr, &s_dst_mac_addr);
}

ipv4_addr_t wifi_get_src_ipv4(void) {
	return s_src_ipv4_addr;
}
ipv4_addr_t wifi_get_dst_ipv4(void) {
	return s_dst_ipv4_addr;
}
