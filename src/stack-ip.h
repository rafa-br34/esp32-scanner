#ifndef _INC_ESP32_SCANNER_STACK_IP
#define _INC_ESP32_SCANNER_STACK_IP

#include "common.h"

#include <stdint.h>


/*
 *
 * IPv4 Headers
 *
 */


typedef union __attribute__((packed)) {
	struct {
		uint8_t a, b, c, d;
	} u8;
	struct {
		uint16_t a, b;
	} u16;
	uint32_t u32;
	uint8_t bytes[4];
} ipv4_addr_t;

#define IPV4_LITERAL_TO_U32(a, b, c, d) ((((uint32_t)(a) & 0xFFu) << 24) | (((uint32_t)(b) & 0xFFu) << 16) | (((uint32_t)(c) & 0xFFu) << 8) | (((uint32_t)(d) & 0xFFu)))

#define IPV4FMT_STR       "%d.%d.%d.%d"
#define IPV4FMT_ARR(ipv4) ((const uint8_t*)(ipv4))[0], \
						  ((const uint8_t*)(ipv4))[1], \
						  ((const uint8_t*)(ipv4))[2], \
						  ((const uint8_t*)(ipv4))[3],
#define IPV4FMT_VAL(ipv4) (ipv4)->bytes[0], \
						  (ipv4)->bytes[1], \
						  (ipv4)->bytes[2], \
						  (ipv4)->bytes[3]
#define IPV4FMT_U32(ipv4) ((ipv4) >> 24) & 0xFF, \
						  ((ipv4) >> 16) & 0xFF, \
						  ((ipv4) >> 8) & 0xFF,  \
						  (ipv4) & 0xFF


typedef struct __attribute__((packed)) {
	uint32_t src_addr;
	uint32_t dst_addr;
	uint8_t zero;
	uint8_t protocol;
	uint16_t length;
} ipv4_pseudo_hdr_t;

typedef struct __attribute__((packed)) {
	uint8_t ver_ihl;
	uint8_t dscp_ecn; // AKA Type of Service
	uint16_t total_length;
	uint16_t id;
	uint16_t flags_frag;
	uint8_t ttl;
	uint8_t protocol;
	uint16_t checksum;
	ipv4_addr_t src_addr;
	ipv4_addr_t dst_addr;
} ipv4_hdr_t;


// --- Version & IHL (8-bit field) ---

static inline uint8_t ipv4_encode_ver_ihl(uint8_t ver, uint8_t ihl) {
	return (ihl & 0x0F) | ((ver & 0x0F) << 4);
}

static inline void ipv4_decode_ver_ihl(uint8_t value, uint8_t* ver, uint8_t* ihl) {
	if (ver) *ver = (value & 0xF0) >> 4;
	if (ihl) *ihl = (value & 0x0F);
}

// --- DSCP & ECN (8-bit field) ---

static inline uint8_t ipv4_encode_dscp_ecn(uint8_t dscp, uint8_t ecn) {
	return (ecn & 0x03) | ((dscp & 0x3F) << 2);
}

static inline void ipv4_decode_dscp_ecn(uint8_t value, uint8_t* dscp, uint8_t* ecn) {
	if (dscp) *dscp = (value & 0xFC) >> 2;
	if (ecn) *ecn = (value & 0x03);
}

// --- Flags & Fragment Offset (16-bit field) ---

static inline uint16_t ipv4_encode_flags_offset(uint8_t flags, uint16_t offset) {
	return (offset & 0x1FFF) | ((uint16_t)(flags & 0x07) << 13);
}

static inline void ipv4_decode_flags_offset(uint16_t value, uint8_t* flags, uint16_t* offset) {
	if (flags) *flags = (value & 0xE000) >> 13;
	if (offset) *offset = (value & 0x1FFF);
}

/*
 *
 * IPv6 Headers
 *
 */


typedef union __attribute__((packed)) {
	struct {
		uint16_t a, b, c, d, e, f, g, h;
	} u16;
	struct {
		uint32_t a, b, c, d;
	} u32;
	uint8_t bytes[16];
} ipv6_addr_t;


#define IPV6FMT_STR       "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x"
#define IPV6FMT_ARR(ipv6) ((const uint8_t*)(ipv6))[0], ((const uint8_t*)(ipv6))[1],   \
						  ((const uint8_t*)(ipv6))[2], ((const uint8_t*)(ipv6))[3],   \
						  ((const uint8_t*)(ipv6))[4], ((const uint8_t*)(ipv6))[5],   \
						  ((const uint8_t*)(ipv6))[6], ((const uint8_t*)(ipv6))[7],   \
						  ((const uint8_t*)(ipv6))[8], ((const uint8_t*)(ipv6))[9],   \
						  ((const uint8_t*)(ipv6))[10], ((const uint8_t*)(ipv6))[11], \
						  ((const uint8_t*)(ipv6))[12], ((const uint8_t*)(ipv6))[13], \
						  ((const uint8_t*)(ipv6))[14], ((const uint8_t*)(ipv6))[15]
#define IPV6FMT_VAL(ipv6) (ipv6)->bytes[0], (ipv6)->bytes[1],   \
						  (ipv6)->bytes[2], (ipv6)->bytes[3],   \
						  (ipv6)->bytes[4], (ipv6)->bytes[5],   \
						  (ipv6)->bytes[6], (ipv6)->bytes[7],   \
						  (ipv6)->bytes[8], (ipv6)->bytes[9],   \
						  (ipv6)->bytes[10], (ipv6)->bytes[11], \
						  (ipv6)->bytes[12], (ipv6)->bytes[13], \
						  (ipv6)->bytes[14], (ipv6)->bytes[15]


struct __attribute__((packed)) ipv6_pseudo_hdr_t {
	ipv6_addr_t src_addr;
	ipv6_addr_t dst_addr;
	uint32_t length;
	uint8_t zero[3];
	uint8_t next_hdr;
};

struct __attribute__((packed)) ipv6_hdr_t {
	uint32_t ver_tclass_flow_label;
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