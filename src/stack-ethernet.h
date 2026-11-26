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

#define MACFMT_STR      "%02X:%02X:%02X:%02X:%02X:%02X"
#define MACFMT_ARR(mac) (((const uint8_t* const)(mac))[0]), (((const uint8_t* const)(mac))[1]), \
						(((const uint8_t* const)(mac))[2]), (((const uint8_t* const)(mac))[3]), \
						(((const uint8_t* const)(mac))[4]), (((const uint8_t* const)(mac))[5])
#define MACFMT_VAL(mac) MACFMT_ARR((mac)->bytes)

static inline __attribute__((always_inline)) void eth_addr_set(eth_addr_t* dst, const void* src) {
	dst->bytes[0] = ((const uint8_t*)src)[0];
	dst->bytes[1] = ((const uint8_t*)src)[1];
	dst->bytes[2] = ((const uint8_t*)src)[2];
	dst->bytes[3] = ((const uint8_t*)src)[3];
	dst->bytes[4] = ((const uint8_t*)src)[4];
	dst->bytes[5] = ((const uint8_t*)src)[5];
}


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