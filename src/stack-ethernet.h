#ifndef _INC_ESP32_SCANNER_STACK_ETHERNET
#define _INC_ESP32_SCANNER_STACK_ETHERNET

#include "common.h"

#include <stddef.h>
#include <stdint.h>

_ESP32SCAN_DEF(eth_addr_t, union);
union __attribute__((packed)) eth_addr_t {
	struct {
		uint16_t a, b, c;
	} u16;

	uint8_t bytes[6];
};

_ESP32SCAN_DEF(eth_hdr_t, struct);
struct __attribute__((packed)) eth_hdr_t {
	eth_addr_t dst_mac;
	eth_addr_t src_mac;
	uint16_t ether_type;
};


#endif