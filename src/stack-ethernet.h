#ifndef _INC_ESP32_SCANNER_STACK_ETHERNET
#define _INC_ESP32_SCANNER_STACK_ETHERNET

#include "common.h"

#include <stddef.h>
#include <stdint.h>


typedef union __attribute__((packed)) {
	struct {
		uint16_t a, b, c;
	} u16;

	uint8_t bytes[6];
} eth_addr_t;

enum eth_ether_type_t {
	ETHER_TYPE_IPV4 = 0x0800,
	ETHER_TYPE_ARP = 0x0806,
	ETHER_TYPE_IPV6 = 0x86DD,
};

typedef struct __attribute__((packed)) {
	eth_addr_t dst_mac;
	eth_addr_t src_mac;
	uint16_t ether_type;
} eth_hdr_t;


#endif