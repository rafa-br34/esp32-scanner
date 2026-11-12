#ifndef _INC_ESP32_SCANNER_STACK_IP
#define _INC_ESP32_SCANNER_STACK_IP

#include "common.h"

#include <stddef.h>
#include <stdint.h>

_ESP32SCAN_DEF(ipv4_addr_t, union);
union __attribute__((packed)) ipv4_addr_t {
	struct {
		uint8_t a, b, c, d;
	} u8;
	struct {
		uint16_t a, b;
	} u16;
	uint32_t u32;
	uint8_t bytes[4];
};

_ESP32SCAN_DEF(ipv6_addr_t, union);
union __attribute__((packed)) ipv6_addr_t {
	struct {
		uint16_t a, b, c, d, e, f, g, h;
	} u16;
	struct {
		uint32_t a, b, c, d;
	} u32;
	uint8_t bytes[16];
};


struct __attribute__((packed)) ipv6_pseudo_hdr_t {
	ipv6_addr_t src_addr;
	ipv6_addr_t dst_addr;
	uint32_t length;
	uint8_t zero[3];
	uint8_t next_hdr;
};

struct __attribute__((packed)) ipv6_hdr_t {
	uint32_t ver_tclass_label;
	uint16_t length;
	uint8_t next_hdr;
	uint8_t hop_limit;
	ipv6_addr_t src_addr;
	ipv6_addr_t dst_addr;
};

inline uint32_t ipv6_ver_tc_flow(uint8_t ver, uint8_t traffic_class, uint32_t flow_label) {
	return (((uint32_t)ver & 0x0F) << 28) |
		   (((uint32_t)traffic_class & 0xFF) << 20) |
		   (flow_label & 0x000FFFFF);
}


#endif