#include "main-scan.h"

#include <stdbool.h>
#include <string.h>

#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>

#include <esp_log.h>
#include <esp_netif.h>
#include <esp_wifi.h>
#include <esp_private/wifi.h>

#include <lwip/pbuf.h>

#define SCAN_RX_QUEUE_LEN  16
#define SCAN_RX_TASK_STACK 4096
#define SCAN_RX_TASK_PRIO  5


static scan_state_t s_state = {};
static QueueHandle_t s_rx_queue;
static esp_netif_t* s_sta_netif;
static TaskHandle_t s_rx_task;


static inline __attribute__((always_inline)) uint32_t cookie_ipv4_tcp(
	const uint32_t src_addr,
	const uint32_t dst_addr,
	const uint16_t src_port,
	const uint16_t dst_port,
	const uint32_t salt
) {
	uint32_t msg_data[] = {
		src_addr,
		dst_addr,
		src_port,
		dst_port
	};
	return xxhash32_digest(msg_data, sizeof(msg_data), salt);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
static esp_err_t scan_rx_l2_cb(void* pkt_data, uint16_t pkt_size, void* internal_buffer) {
	const eth_hdr_t* eth_hdr = (const eth_hdr_t*)pkt_data;
	const uint32_t flags = s_state.rx_flags;

	const uint16_t rx_desired_min_pkt_size = s_state.rx_desired_min_pkt_size;
	const uint16_t rx_desired_ether_type = s_state.rx_desired_ether_type;
	const uint8_t rx_desired_ip_nexthdr = s_state.rx_desired_ip_nexthdr;

	s_state.rx_stat_total++;

	// @todo Do we extract this entire thing to another function so we return instead of goto every other statement.
	// But eh, gotos are fast.
	if (!_SCN_BFLAG(flags, RX_FLAGS_CAPTURE) || s_rx_queue == NULL)
		goto _reject;

	// We blindly assume that `rx_desired_min_pkt_size` will be enough. Meaning we didn't lie to ourselves.
	// And of course, if that isn't the case then it will short circuit and thus skip checking `ether_type`
	if (pkt_size < rx_desired_min_pkt_size || ntohs(eth_hdr->ether_type) != rx_desired_ether_type)
		goto _reject;

	const uint32_t cookie_entropy = s_state.cookie_entropy;

	if (ETHER_TYPE_IPV4 == rx_desired_ether_type) {
		const ipv4_hdr_t* ipv4_hdr = (ipv4_hdr_t*)(eth_hdr + 1);

		if (ipv4_hdr->protocol != rx_desired_ip_nexthdr)
			goto _reject;

		if (IP_PROTO_TCP == rx_desired_ip_nexthdr) {
			// Hocus-pocus the roles were reversed, we are now this packet's dst
			const tcp_hdr_t* tcp_hdr = (tcp_hdr_t*)(ipv4_hdr + 1);
			const uint32_t hash = cookie_ipv4_tcp(
				ntohl(ipv4_hdr->dst_addr.u32),
				ntohl(ipv4_hdr->src_addr.u32),
				ntohs(tcp_hdr->dst_port),
				ntohs(tcp_hdr->src_port),
				cookie_entropy
			);

			// The remote will set ack_num = seq_num + 1, so we do the reverse
			// It is normal for it to overflow
			if (hash != ntohl(tcp_hdr->ack_num) - 1)
				goto _reject;
		}
	}
	// Implement IPv6
	else {
		assert(!"Invalid state or IPv6 not implemented");
		ESP_LOGE(LOG_TAG, "Invalid state or IPv6 not implemented, aborting");
		abort();
	}

	// We got past the witches castle.
	struct pbuf* pkt_buf = pbuf_alloc(PBUF_RAW, pkt_size, PBUF_RAM);

	if (pkt_buf == NULL) {
		s_state.rx_stat_failures++; // Failed to alloc
		goto _discard;
	}
	else if (pbuf_take(pkt_buf, pkt_data, pkt_size) == ERR_OK && xQueueSend(s_rx_queue, &pkt_buf, 0) == pdTRUE)
		s_state.rx_stat_forwarded++;
	else {
		pbuf_free(pkt_buf);
		s_state.rx_stat_failures++; // Failed to enqueue
		goto _discard;
	}

_reject:
	if (s_sta_netif) {
		s_state.rx_stat_rejected++;
		return esp_netif_receive(s_sta_netif, pkt_data, pkt_size, internal_buffer);
	}

_discard:
	// @todo Shouldn't we be discarding way more packets?? weird
	s_state.rx_stat_discarded++;
	esp_wifi_internal_free_rx_buffer(internal_buffer);
	return ESP_OK;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void scanner_task_rx(void* _ptr) {
	struct pbuf* pkt_buf;
	uint32_t parsed = 0;

	ESP_LOGI(LOG_TAG_NAME("scanner_task_rx"), "RX task initialized");

	for (;;) {
		if (xQueueReceive(s_rx_queue, &pkt_buf, portMAX_DELAY) != pdTRUE)
			continue;

		const eth_hdr_t* eth_hdr = (eth_hdr_t*)pkt_buf->payload;
		const ipv4_hdr_t* ipv4_hdr = (ipv4_hdr_t*)(eth_hdr + 1);
		const tcp_hdr_t* tcp_hdr = (tcp_hdr_t*)(ipv4_hdr + 1);

		uint16_t tcp_flags = TCP_DECODE_FLAGS(tcp_hdr->hdrsize_and_flags);

		uint32_t src_addr = ntohl(ipv4_hdr->src_addr.u32);
		uint16_t src_port = ntohs(tcp_hdr->src_port);

		ESP_LOGI(
			LOG_TAG,
			"[%s] Address: %8X port: %hu",
			(tcp_flags & (TCP_FG_SYN | TCP_FG_ACK)) ? "OPEN" : "CLOSED",
			src_addr,
			src_port
		);

		pbuf_free(pkt_buf);

		if ((++parsed & 0x1000) == 0) {
			ESP_LOGI(
				LOG_TAG,
				"rx_total=%u rx_rejected=%u rx_discarded=%u rx_failures=%u",
				s_state.rx_stat_total,
				s_state.rx_stat_rejected,
				s_state.rx_stat_discarded,
				s_state.rx_stat_failures
			);
		}
	}
}


// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
void scan_l2_hook_init() {
	if (s_rx_queue != NULL)
		return;

	s_rx_queue = xQueueCreate(SCAN_RX_QUEUE_LEN, sizeof(struct pbuf*));
	if (s_rx_queue == NULL) {
		ESP_LOGE(LOG_TAG, "No memory for the rx queue");
		return;
	}

	s_sta_netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
	if (s_sta_netif == NULL)
		ESP_LOGW(LOG_TAG, "No WIFI_STA_DEF netif: frames will be captured but never forwarded");

	ESP_ERROR_CHECK(esp_wifi_internal_reg_rxcb(WIFI_IF_STA, scan_rx_l2_cb));

	if (xTaskCreate(scanner_task_rx, "scanner_task_rx", SCAN_RX_TASK_STACK, &s_state, SCAN_RX_TASK_PRIO, &s_rx_task) != pdPASS)
		ESP_LOGE(LOG_TAG, "No memory for the rx task");

	ESP_LOGI(LOG_TAG, "L2 gate init complete");
}


scan_state_t* scan_state_get() {
	return &s_state;
}


void scanner_task_tx(scan_state_t* scan) {
	while (true) {
		for (uint16_t port_idx = 0; port_idx < scan->port_range.port_count; port_idx++) {
		}
	}
}
