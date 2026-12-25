#include "main-scan.h"

#include "main-control-loop.h"
#include "ctrl-status.h"

#include <stdbool.h>
#include <string.h>
#include <assert.h>

#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>

#include <esp_log.h>
#include <esp_netif.h>
#include <esp_wifi.h>
#include <esp_private/wifi.h>

#include <lwip/pbuf.h>
#include <lwip/def.h>

#define SCAN_TX_TASK_STACK          4096
#define SCAN_TX_TASK_PRIO           4
#define SCAN_RX_QUEUE_LEN           64
#define SCAN_RX_TASK_STACK          4096
#define SCAN_RX_TASK_PRIO           5
#define SCAN_STOP_TIMEOUT_MS        2000
#define SCAN_RX_DRAIN_MS            500
#define SCAN_RX_ACTIVITY_TIMEOUT_MS 50

static scan_state_t s_state;
static QueueHandle_t s_rx_queue;
static esp_netif_t* s_sta_netif;

static TaskHandle_t s_rx_task;
static TaskHandle_t s_tx_task;

volatile static bool s_rx_running;
volatile static bool s_tx_running;
volatile static bool s_tx_halt_signal;

static SemaphoreHandle_t s_rx_task_halted;
static SemaphoreHandle_t s_tx_task_halted;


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
	return xxhash32_quick(msg_data, sizeof(msg_data), salt);
}

/*
 * --------------------------------------------------------------------------------------
 * RX section
 * --------------------------------------------------------------------------------------
 */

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
		goto _forward;

	if (pkt_size < sizeof(eth_hdr_t))
		goto _discard;

	// We blindly assume that `rx_desired_min_pkt_size` will be enough. Meaning we didn't lie to ourselves.
	if (pkt_size < rx_desired_min_pkt_size || ntohs(eth_hdr->ether_type) != rx_desired_ether_type)
		goto _forward;

	const uint32_t cookie_entropy = s_state.cookie_entropy;

	if (ETHER_TYPE_IPV4 == rx_desired_ether_type) {
		const ipv4_hdr_t* ipv4_hdr = (const ipv4_hdr_t*)(eth_hdr + 1);

		if (ipv4_hdr->protocol != rx_desired_ip_nexthdr)
			goto _forward;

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
				goto _forward;
		}
	}
	// Implement IPv6
	else {
		goto _forward;
	}

	// We got past the witches castle and can now capture our packet in peace (hopefully).
	struct pbuf* pkt_buf = pbuf_alloc(PBUF_RAW, pkt_size, PBUF_RAM);

	if (pkt_buf == NULL) {
		s_state.rx_stat_failures++; // Failed to alloc
		goto _discard;
	}
	else if (pbuf_take(pkt_buf, pkt_data, pkt_size) == ERR_OK && xQueueSend(s_rx_queue, &pkt_buf, 0) == pdTRUE) {
		s_state.rx_stat_captured++;
		esp_wifi_internal_free_rx_buffer(internal_buffer);
		return ESP_OK;
	}
	else {
		pbuf_free(pkt_buf);
		s_state.rx_stat_failures++; // Failed to enqueue
		goto _discard;
	}

_forward:
	if ((flags & RX_FLAGS_FORWARD) && s_sta_netif != NULL) {
		s_state.rx_stat_forwarded++;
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

	while (true) {
		if (xQueueReceive(s_rx_queue, &pkt_buf, pdMS_TO_TICKS(SCAN_RX_ACTIVITY_TIMEOUT_MS)) != pdTRUE) {
			status_scan_rx_timeout();
			continue;
		}

		if (pkt_buf == NULL)
			goto _exit;

		const eth_hdr_t* eth_hdr = (const eth_hdr_t*)pkt_buf->payload;
		const ipv4_hdr_t* ipv4_hdr = (const ipv4_hdr_t*)(eth_hdr + 1);
		const tcp_hdr_t* tcp_hdr = (const tcp_hdr_t*)(ipv4_hdr + 1);

		const uint16_t tcp_flags = TCP_DECODE_FLAGS(ntohs(tcp_hdr->hdrsize_and_flags));

		// Same classification, on the wire. The protocol layer owns the queue and
		// drops entries instead of blocking the RX worker.
		HostEntry host_entry = HostEntry_init_zero;

		host_entry.host_addr.size = sizeof(uint32_t);
		// Already in network order on the wire, which is the schema's contract
		memcpy(host_entry.host_addr.bytes, &ipv4_hdr->src_addr.u32, sizeof(uint32_t)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
		host_entry.host_port.size = sizeof(uint16_t);
		memcpy(host_entry.host_port.bytes, &tcp_hdr->src_port, sizeof(uint16_t)); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)

		if (tcp_flags & TCP_FG_RST) {
			host_entry.host_state = HostState_HOST_STATE_TCP_CLOSED;
			host_entry.host_state_reason = HostStateReason_HOST_STATE_REASON_RST;
		}
		else if (tcp_flags & TCP_FG_SYN) {
			host_entry.host_state = HostState_HOST_STATE_TCP_OPEN;
			host_entry.host_state_reason = HostStateReason_HOST_STATE_REASON_SYN_ACK;
		}

		host_entry.elapsed_ms = (uint32_t)((xTaskGetTickCount() - s_state.start_time) * portTICK_PERIOD_MS);

		control_loop_tx_host_entry(&host_entry);
		status_scan_rx_notify();

		pbuf_free(pkt_buf);
	}

_exit:
	s_rx_task = NULL;
	s_rx_running = false;

	ESP_LOGI(LOG_TAG, "[scanner_rx_worker] exit");
	xSemaphoreGive(s_rx_task_halted);
	vTaskDelete(NULL);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static void scanner_kill_rx_worker() {
	if (!s_rx_running)
		return;

	ESP_LOGI(LOG_TAG, "Killing RX task");
	struct pbuf* sentinel = NULL;
	if (xQueueSendToBack(s_rx_queue, &sentinel, portMAX_DELAY) == pdTRUE)
		ESP_LOGI(LOG_TAG, "Sentinel mailed, waiting for semaphore");
	else {
		ESP_LOGE(LOG_TAG, "Failed to mail sentinel to RX task");
		return;
	}

	if (xSemaphoreTake(s_rx_task_halted, pdMS_TO_TICKS(SCAN_STOP_TIMEOUT_MS)) == true)
		ESP_LOGI(LOG_TAG, "RX task killed");
	else
		ESP_LOGW(LOG_TAG, "RX task did not stop within %u ms", SCAN_STOP_TIMEOUT_MS);
}


/*
 * --------------------------------------------------------------------------------------
 * TX section
 * --------------------------------------------------------------------------------------
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static esp_err_t enqueue_tx_frame(struct pbuf* frame_buf) {
	size_t attempts = 0;

	while (true) {
		if (s_tx_halt_signal)
			return ESP_ERR_INVALID_STATE;

		attempts++;
		const esp_err_t err = esp_wifi_internal_tx(WIFI_IF_STA, frame_buf->payload, frame_buf->len);

		if (err == ESP_OK)
			return ESP_OK;

		if (s_tx_halt_signal)
			return ESP_ERR_INVALID_STATE;

		s_state.tx_stat_failure++;

		vTaskDelay(pdMS_TO_TICKS(attempts));
	}
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
void scanner_tx_worker(void* task_param) {
	s_tx_running = true;
	_SCN_UNUSED(task_param);

	const size_t frame_len = sizeof(eth_hdr_t) + sizeof(ipv4_hdr_t) + sizeof(tcp_hdr_t);
	const size_t frame_alloc = frame_len < 60 ? 60 : frame_len; // Ethernet minimum excluding the FCS
	const uint64_t address_count = ipv4range_count(&s_state.ip_range.v4);
	const uint32_t port_count = s_state.port_range.port_count;
	const uint32_t throttler_rate = s_state.throttler_rate;
	size_t throttler_batch = 0;
	uint32_t sent = 0;
	struct pbuf* frame_buf = NULL;
	const uint8_t* const dst_mac = s_state.eth_dst.bytes;

	if (
		address_count == 0 ||
		address_count > UINT32_MAX ||
		port_count == 0 ||
		s_state.ip_src.v4.u32 == 0 ||
		!(dst_mac[0] | dst_mac[1] | dst_mac[2] | dst_mac[3] | dst_mac[4] | dst_mac[5])
	) {
		ESP_LOGE(
			LOG_TAG,
			"Scan config incomplete: addrs=%llu ports=%u src=%08lx dst_mac=" MACFMT_STR,
			(unsigned long long)address_count,
			port_count,
			(unsigned long)s_state.ip_src.v4.u32,
			MACFMT_ARR(dst_mac)
		);
		goto _exit;
	}

	s_state.rx_desired_ether_type = ETHER_TYPE_IPV4;
	s_state.rx_desired_ip_nexthdr = IP_PROTO_TCP;
	s_state.rx_desired_min_pkt_size = (uint16_t)frame_len;
	s_state.cookie_entropy = xorwow(&g_xorwow_state);
	s_state.rx_flags |= RX_FLAGS_CAPTURE;

	blackrock32_t br32_address;
	blackrock32_init(&br32_address, (uint32_t)address_count, xorwow(&g_xorwow_state), 4);

	frame_buf = pbuf_alloc(PBUF_RAW, (uint16_t)frame_alloc, PBUF_RAM);
	if (frame_buf == NULL) {
		ESP_LOGE(LOG_TAG, "pbuf_alloc failed");
		goto _exit;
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
	eth_addr_set(&eth_hdr->src_mac, &s_state.eth_src);
	eth_addr_set(&eth_hdr->dst_mac, &s_state.eth_dst);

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
			if (s_tx_halt_signal)
				goto _done;

			// Pause the scan while the control link is down or when results
			// are piling up faster than the link can deliver them.
			while (!control_loop_scan_allowed()) {
				if (s_tx_halt_signal)
					goto _done;

				vTaskDelay(pdMS_TO_TICKS(10));
			}

			if (throttler_rate != 0) {
				if (s_tx_halt_signal)
					goto _done;

				if (throttler_batch == 0)
					throttler_batch = throttler_next(&s_state.throttler);

				if (s_tx_halt_signal)
					goto _done;

				throttler_batch--;
			}

			uint32_t dst_addr = ipv4range_select(
				&s_state.ip_range.v4,
				blackrock32_shuffle(&br32_address, addr_idx)
			);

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

			const esp_err_t tx_result = enqueue_tx_frame(frame_buf);

			if (tx_result != ESP_OK)
				goto _done;

			s_state.tx_stat_total++;

			if ((++sent & 0x3FF) == 0) {
				ESP_LOGI(
					LOG_TAG,
					"tx_sent=%u rx_total=%u rx_forwarded=%u rx_discarded=%u rx_failures=%u",
					sent,
					s_state.rx_stat_total,
					s_state.rx_stat_forwarded,
					s_state.rx_stat_discarded,
					s_state.rx_stat_failures
				);

				if (s_tx_halt_signal)
					goto _done;

				vTaskDelay(1);
			}
		}
	}

_done:
	if (frame_buf != NULL)
		pbuf_free(frame_buf);

_exit:
	s_tx_task = NULL;
	s_tx_running = false;
	s_tx_halt_signal = false;

	const uint32_t elapsed_ms = (uint32_t)((xTaskGetTickCount() - s_state.start_time) * portTICK_PERIOD_MS);
	const uint32_t avg_pps = elapsed_ms > 0 ? (uint32_t)(((uint64_t)sent * 1000ULL) / elapsed_ms) : 0;

	ESP_LOGI(
		LOG_TAG,
		"[scanner_tx_worker] exit (sent=%u, elapsed=%u ms, avg=%u pps)",
		sent,
		elapsed_ms,
		avg_pps
	);
	xSemaphoreGive(s_tx_task_halted);
	vTaskDelete(NULL);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static void scanner_kill_tx_worker() {
	if (!s_tx_running)
		return;

	s_tx_halt_signal = true;
	if (xSemaphoreTake(s_tx_task_halted, pdMS_TO_TICKS(SCAN_STOP_TIMEOUT_MS)) == pdTRUE)
		ESP_LOGI(LOG_TAG, "TX task killed");
	else
		ESP_LOGW(LOG_TAG, "TX task did not stop within %u ms", SCAN_STOP_TIMEOUT_MS);
}


/*
 * --------------------------------------------------------------------------------------
 * Control section
 * --------------------------------------------------------------------------------------
 */

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static bool create_semaphore(SemaphoreHandle_t* semaphore_handle, const char* semaphore_name) {
	assert(semaphore_handle);
	assert(semaphore_name);

	if (*semaphore_handle)
		return true;

	*semaphore_handle = xSemaphoreCreateBinary();

	if (*semaphore_handle == NULL) {
		ESP_LOGE(LOG_TAG, "No memory for the %s semaphore", semaphore_name);
		return false;
	}

	return true;
}

void scanner_set_throttler_rate(uint32_t rate) {
	s_state.throttler_rate = rate;

	if (rate != 0)
		throttler_init(&s_state.throttler, rate, 1, 512);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
void scan_l2_hook_init(void) {
	// Semaphores
	if (!create_semaphore(&s_rx_task_halted, "s_rx_task_halted"))
		return;
	if (!create_semaphore(&s_tx_task_halted, "s_tx_task_halted"))
		return;

	// Queue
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

	// Make sure we wont nuke the stack
	s_state.rx_flags = RX_FLAGS_FORWARD;

	ESP_ERROR_CHECK(esp_wifi_internal_reg_rxcb(WIFI_IF_STA, scan_rx_l2_cb));
	ESP_LOGI(LOG_TAG, "Layer 2 gate init complete");
}

scan_state_t* scan_get(void) {
	return &s_state;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
bool scanner_start(void) {
	BaseType_t x_returned;

	if (s_rx_queue == NULL) {
		ESP_LOGE(LOG_TAG, "scanner_start() before scan_l2_hook_init()");
		return false;
	}

	if (s_rx_running || s_tx_running) {
		ESP_LOGW(LOG_TAG, "Scan already running, stop it prior to calling scanner_start()");
		return false;
	}

	// Drain possibly stale semaphores
	xSemaphoreTake(s_rx_task_halted, 0);
	xSemaphoreTake(s_tx_task_halted, 0);

	s_state.start_time = xTaskGetTickCount();
	s_state.stop_time = pdMS_TO_TICKS(SCAN_RX_DRAIN_MS);
	s_state.tx_stat_total = 0;
	s_state.tx_stat_failure = 0;
	s_state.rx_stat_total = 0;
	s_state.rx_stat_captured = 0;
	s_state.rx_stat_forwarded = 0;
	s_state.rx_stat_discarded = 0;
	s_state.rx_stat_failures = 0;

	s_rx_running = true;
	x_returned = xTaskCreate(
		scanner_rx_worker,
		"scanner_rx_worker",
		SCAN_RX_TASK_STACK,
		NULL,
		SCAN_RX_TASK_PRIO,
		&s_rx_task
	);
	if (x_returned != pdPASS) {
		s_rx_running = false;
		ESP_LOGE(LOG_TAG, "No memory for the RX task");
		return false;
	}


	s_tx_running = true;
	x_returned = xTaskCreate(
		scanner_tx_worker,
		"scanner_tx_worker",
		SCAN_TX_TASK_STACK,
		NULL,
		SCAN_TX_TASK_PRIO,
		&s_tx_task
	);
	if (x_returned != pdPASS) {
		s_tx_running = false;
		ESP_LOGE(LOG_TAG, "No memory for the TX task");
		scanner_kill_rx_worker();
		return false;
	}

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
void scanner_stop(void) {
	if (s_rx_queue == NULL) {
		ESP_LOGW(LOG_TAG, "scanner_stop() before scan_l2_hook_init()");
		return;
	}

	const bool tx_was_running = s_tx_running;
	scanner_kill_tx_worker();
	if (tx_was_running)
		vTaskDelay(s_state.stop_time);

	s_state.rx_flags = (s_state.rx_flags | RX_FLAGS_FORWARD) & ~RX_FLAGS_CAPTURE;
	scanner_kill_rx_worker();

	// Dump any frame remnants
	struct pbuf* pkt_frame;
	while (xQueueReceive(s_rx_queue, &pkt_frame, 0) == pdTRUE)
		pbuf_free(pkt_frame);

	ESP_LOGI(LOG_TAG, "Scan stopped");
}

bool scan_running(void) {
	return s_tx_running && s_rx_running;
}

bool scanner_tx_running(void) {
	return s_tx_running;
}

bool scanner_rx_running(void) {
	return s_rx_running;
}
