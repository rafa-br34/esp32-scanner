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
#include <lwip/def.h>

#define SCAN_TX_TASK_STACK 4096
#define SCAN_TX_TASK_PRIO  4
#define SCAN_RX_QUEUE_LEN  16
#define SCAN_RX_TASK_STACK 4096
#define SCAN_RX_TASK_PRIO  5


static scan_state_t s_state;
static QueueHandle_t s_rx_queue;
static esp_netif_t* s_sta_netif;
static TaskHandle_t s_rx_task;
static TaskHandle_t s_tx_task;


static inline __attribute__((always_inline)) uint32_t cookie_ipv4_tcp(
	const uint32_t src_addr,
	const uint32_t dst_addr,
	const uint16_t src_port,
	const uint16_t dst_port,
	const uint32_t salt
) {
	const uint32_t msg_data[] = {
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
	if (!(flags & RX_FLAGS_CAPTURE) || s_rx_queue == NULL)
		goto _reject;

	if (pkt_size < sizeof(eth_hdr_t))
		goto _discard;

	// We blindly assume that `rx_desired_min_pkt_size` will be enough. Meaning we didn't lie to ourselves.
	if (pkt_size < rx_desired_min_pkt_size || ntohs(eth_hdr->ether_type) != rx_desired_ether_type)
		goto _reject;

	const uint32_t cookie_entropy = s_state.cookie_entropy;

	if (ETHER_TYPE_IPV4 == rx_desired_ether_type) {
		const ipv4_hdr_t* ipv4_hdr = (const ipv4_hdr_t*)(eth_hdr + 1);

		if (ipv4_hdr->protocol != rx_desired_ip_nexthdr)
			goto _reject;

		if (IP_PROTO_TCP == rx_desired_ip_nexthdr) {
			// Hocus-pocus the roles were reversed, we are now this packet's dst
			const tcp_hdr_t* tcp_hdr = (const tcp_hdr_t*)(ipv4_hdr + 1);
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
		goto _reject;
	}

	// We got past the witches castle.
	struct pbuf* pkt_buf = pbuf_alloc(PBUF_RAW, pkt_size, PBUF_RAM);

	if (pkt_buf == NULL) {
		s_state.rx_stat_failures++; // Failed to alloc
		goto _discard;
	}
	else if (pbuf_take(pkt_buf, pkt_data, pkt_size) != ERR_OK || xQueueSend(s_rx_queue, &pkt_buf, 0) != pdTRUE) {
		pbuf_free(pkt_buf);
		s_state.rx_stat_failures++; // Failed to enqueue
		goto _discard;
	}

	s_state.rx_stat_forwarded++;
	if (!(flags & RX_FLAGS_FORWARD) || s_sta_netif == NULL)
		goto _discard; // Return iface buffer

	return esp_netif_receive(s_sta_netif, pkt_data, pkt_size, internal_buffer);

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
static void scanner_rx_worker(void* task_param) {
	_SCN_UNUSED(task_param);
	ESP_LOGI(LOG_TAG, "[scanner_rx_worker] task initialized");

	struct pbuf* pkt_buf;
	uint32_t parsed = 0;

	while (1) {
		if (xQueueReceive(s_rx_queue, &pkt_buf, portMAX_DELAY) != pdTRUE)
			continue;

		if (pkt_buf == NULL)
			return;

		const eth_hdr_t* eth_hdr = (const eth_hdr_t*)pkt_buf->payload;
		const ipv4_hdr_t* ipv4_hdr = (const ipv4_hdr_t*)(eth_hdr + 1);
		const tcp_hdr_t* tcp_hdr = (const tcp_hdr_t*)(ipv4_hdr + 1);

		const uint16_t tcp_flags = TCP_DECODE_FLAGS(ntohs(tcp_hdr->hdrsize_and_flags));

		uint32_t src_addr = ntohl(ipv4_hdr->src_addr.u32);
		uint16_t src_port = ntohs(tcp_hdr->src_port);

		const char* state = "UNKNOWN";

		if (tcp_flags & TCP_FG_RST)
			state = "CLOSED";
		else if (tcp_flags & TCP_FG_SYN)
			state = "OPEN";

		ESP_LOGI(
			LOG_TAG,
			"[%s] Address: %8X port: %hu",
			state,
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


static esp_err_t enqueue_tx_frame(struct pbuf* frame_buf) {
	size_t attempts = 0;
retry:
	attempts++;
	esp_err_t err = esp_wifi_internal_tx(WIFI_IF_STA, frame_buf->payload, frame_buf->len);

	if (err == ESP_ERR_NO_MEM && attempts < 8) {
		vTaskDelay(10);
		goto retry;
	}
	else if (err != ESP_OK) {
		ESP_LOGE(LOG_TAG, "esp_wifi_internal_tx failed: %s", esp_err_to_name(err));
		return err;
	}

	if (attempts > 4)
		ESP_LOGI(LOG_TAG, "esp_wifi_internal_tx worked after %u attempts", attempts);

	return ESP_OK;
}

void scanner_tx_worker(void* task_param) {
	_SCN_UNUSED(task_param);

	const size_t frame_len = sizeof(eth_hdr_t) + sizeof(ipv4_hdr_t) + sizeof(tcp_hdr_t);
	const size_t frame_alloc = frame_len < 60 ? 60 : frame_len; // Ethernet minimum excluding the FCS
	const uint64_t address_count = ipv4range_count(&s_state.ip_range.v4);
	const uint32_t port_count = s_state.port_range.port_count;
	uint32_t tx_fail = 0;
	uint32_t sent = 0;

	if (address_count == 0 || address_count > UINT32_MAX || port_count == 0 || s_state.ip_src.v4.u32 == 0) {
		ESP_LOGE(LOG_TAG, "Scan config incomplete (bad ip/port range or source address)");
		return;
	}

	s_state.rx_desired_ether_type = ETHER_TYPE_IPV4;
	s_state.rx_desired_ip_nexthdr = IP_PROTO_TCP;
	s_state.rx_desired_min_pkt_size = (uint16_t)frame_len;
	s_state.cookie_entropy = xorwow(&g_xorwow_state);
	s_state.rx_flags |= RX_FLAGS_CAPTURE;

	blackrock32_t br32_address;
	blackrock32_init(&br32_address, (uint32_t)address_count, xorwow(&g_xorwow_state), 4);

	struct pbuf* frame_buf = pbuf_alloc(PBUF_RAW, (uint16_t)frame_alloc, PBUF_RAM);
	if (frame_buf == NULL) {
		ESP_LOGE(LOG_TAG, "pbuf_alloc failed");
		return;
	}

	blackrock32_t br32_port;
	blackrock32_init(&br32_port, port_count, xorwow(&g_xorwow_state), 8);

	// NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memset(frame_buf->payload, 0, frame_alloc);

	eth_hdr_t* eth_hdr = (eth_hdr_t*)(frame_buf->payload);
	ipv4_hdr_t* ipv4_hdr = (ipv4_hdr_t*)(eth_hdr + 1);
	tcp_hdr_t* tcp_hdr = (tcp_hdr_t*)(ipv4_hdr + 1);

	uint32_t src_addr = ntohl(s_state.ip_src.v4.u32);

	//
	// Ethernet
	eth_hdr->ether_type = PP_HTONS(ETHER_TYPE_IPV4);
	memmove(&eth_hdr->src_mac, &s_state.eth_src, 6); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	memmove(&eth_hdr->dst_mac, &s_state.eth_dst, 6); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

	//
	// IPv4
	ipv4_hdr->ver_ihl = ipv4_encode_ver_ihl(4, sizeof(ipv4_hdr_t) / 4);
	ipv4_hdr->dscp_ecn = ipv4_encode_dscp_ecn(0, 0);
	ipv4_hdr->total_length = htons(sizeof(ipv4_hdr_t) + sizeof(tcp_hdr_t));
	ipv4_hdr->id = 0;
	ipv4_hdr->flags_frag = htons(ipv4_encode_flags_offset(2, 0));
	ipv4_hdr->ttl = 128;
	ipv4_hdr->protocol = IP_PROTO_TCP;
	ipv4_hdr->checksum = 0;
	ipv4_hdr->src_addr.u32 = htonl(src_addr);

	//
	// TCP
	tcp_pseudo_hdr_t tcp_pseudo_hdr;

	tcp_pseudo_hdr.src_addr = htonl(src_addr);
	tcp_pseudo_hdr.zero = 0;
	tcp_pseudo_hdr.proto = IP_PROTO_TCP;
	tcp_pseudo_hdr.pkt_len = htons(sizeof(tcp_hdr_t));

	tcp_hdr->ack_num = htonl(0x00000000);
	tcp_hdr->hdrsize_and_flags = htons(TCP_ENCODE_HDRSIZE_AND_FLAGS(5, TCP_FG_SYN));
	tcp_hdr->window_size = htons(200);
	tcp_hdr->checksum = 0x0000;
	tcp_hdr->urgent_ptr = 0;

	for (uint32_t port_idx = 0; port_idx < port_count; port_idx++) {
		uint16_t dst_port = port_range_select(
			&s_state.port_range,
			(uint16_t)blackrock32_shuffle(&br32_port, port_idx)
		);
		tcp_hdr->dst_port = htons(dst_port);

		uint32_t xorshift32_state = xorwow(&g_xorwow_state);

		for (uint32_t addr_idx = 0; addr_idx < address_count; addr_idx++) {
			uint32_t dst_addr = blackrock32_shuffle(&br32_address, addr_idx);

			ipv4_hdr->checksum = 0x0000;
			ipv4_hdr->dst_addr.u32 = htonl(dst_addr);
			ipv4_hdr->checksum = internet_checksum_quick(ipv4_hdr, sizeof(ipv4_hdr_t));

			tcp_pseudo_hdr.dst_addr = ipv4_hdr->dst_addr.u32;

			PRNG_XORSHIFT32(xorshift32_state);
			uint16_t src_port = (uint16_t)(xorshift32_state >> 16);

			tcp_hdr->src_port = htons(src_port);
			tcp_hdr->seq_num = htonl(cookie_ipv4_tcp(src_addr, dst_addr, src_port, dst_port, s_state.cookie_entropy));

			tcp_hdr->checksum = 0x0000;
			uint32_t checksum = internet_checksum_process(&tcp_pseudo_hdr, sizeof(tcp_pseudo_hdr), 0);
			checksum = internet_checksum_process(tcp_hdr, sizeof(tcp_hdr_t), checksum);
			tcp_hdr->checksum = internet_checksum_finalize(checksum);

			tx_fail = enqueue_tx_frame(frame_buf) == ESP_OK ? 0 : tx_fail + 1;

			if (tx_fail > 256)
				goto _done;

			if ((++sent & 0x1FF) == 0)
				vTaskDelay(1);
		}
	}

_done:
	pbuf_free(frame_buf);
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
	ESP_LOGI(LOG_TAG, "L2 gate init complete");
}

scan_state_t* get_scan() {
	return &s_state;
}

void start_scan() {
	BaseType_t x_returned;

	x_returned = xTaskCreate(
		scanner_rx_worker,
		"scanner_rx_worker",
		SCAN_RX_TASK_STACK,
		NULL,
		SCAN_RX_TASK_PRIO,
		&s_rx_task
	);
	if (x_returned != pdPASS) {
		ESP_LOGE(LOG_TAG, "No memory for the rx task");
		return;
	}

	x_returned = xTaskCreate(
		scanner_tx_worker,
		"scanner_tx_worker",
		SCAN_TX_TASK_STACK,
		NULL,
		SCAN_TX_TASK_PRIO,
		&s_tx_task
	);
	if (x_returned != pdPASS) {
		ESP_LOGE(LOG_TAG, "No memory for the tx task");
		return;
	}
}

void stop_scan(TickType_t delay_ticks) {

	vTaskDelay(delay_ticks);
	s_state.rx_flags ^= RX_FLAGS_CAPTURE;
}
