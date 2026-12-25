#ifndef _INC_ESP32_SCANNER_SCAN
#define _INC_ESP32_SCANNER_SCAN

#include "common.h"
#include "crypto-internet-checksum.h"
#include "crypto-blackrock.h"
#include "crypto-xorshift.h"
#include "crypto-xxhash32.h"
#include "ctrl-portrange.h"
#include "ctrl-ipv4range.h"
#include "ctrl-ipv6range.h"
#include "ctrl-throttler.h"
#include "stack-ip.h"
#include "stack-ethernet.h"
#include "stack-tcp.h"

#include <stdint.h>

#include <lwip/pbuf.h>
#include <lwip/prot/ip.h>


typedef enum {
	RX_FLAGS_CAPTURE = _SCN_BIT(0),
	// @todo Do we really need this bit given that the stack should always be on?
	RX_FLAGS_FORWARD = _SCN_BIT(1),
} scan_rx_flags_t;


typedef struct {
	TickType_t stop_time;
	TickType_t start_time;   // Set by scanner_start(), the reference for HostEntry.elapsed_ms
	uint32_t cookie_entropy; // Choosen at the beginning of every scan

	port_range_t port_range;
	struct ctrl_throttler throttler;
	uint32_t throttler_rate; // Packets per second, 0 = maximum/unlimited
	union {
		ipv4range_t v4;
		ipv6range_t v6;
	} ip_range;
	union {
		ipv4_addr_t v4;
		ipv6_addr_t v6;
	} ip_src;

	eth_addr_t eth_src;
	eth_addr_t eth_dst;

	volatile uint32_t tx_stat_total;
	volatile uint32_t tx_stat_failure;

	volatile uint32_t rx_flags;
	volatile uint16_t rx_desired_ether_type;
	volatile uint16_t rx_desired_min_pkt_size; // ENSURE that this value is correct, may read out of bounds otherwise
	volatile uint8_t rx_desired_ip_nexthdr;

	volatile uint32_t rx_stat_total;     // Total packets received
	volatile uint32_t rx_stat_captured;  // Total packets enqueued
	volatile uint32_t rx_stat_forwarded; // Total packets that got forwarded (unwanted)
	volatile uint32_t rx_stat_discarded; // Total packets that got discared (destroyed)
	volatile uint32_t rx_stat_failures;  // Total packets that failed to enqueue
} scan_state_t;

void scan_l2_hook_init(void);

scan_state_t* scan_get(void);
// Sets the next scan's pacing rate in packets per second; 0 means unlimited.
void scanner_set_throttler_rate(uint32_t rate);
bool scanner_start(void);
void scanner_stop(void);
bool scan_running(void);
bool scanner_tx_running(void);
bool scanner_rx_running(void);

#endif
