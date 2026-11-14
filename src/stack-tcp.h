#ifndef _INC_ESP32_SCANNER_STACK_TCP
#define _INC_ESP32_SCANNER_STACK_TCP

#include "common.h"

#include <stddef.h>
#include <stdint.h>


typedef struct __attribute__((packed)) {
	uint16_t src_port;
	uint16_t dst_port;
	uint32_t seq_num;
	uint32_t ack_num;
	uint16_t data_off_flags;
	uint16_t window_size;
	uint16_t checksum;
	uint16_t urgent_ptr;
} tcp_hdr_t;

typedef struct __attribute__((packed)) {
	uint32_t src_addr;
	uint32_t dst_addr;
	uint8_t zero;
	uint8_t proto;
	uint16_t pkt_len;
} tcp_pseudo_hdr_t;

#define TCP_MAX_MSS_V4 (576 - 40)
#define TCP_MAX_MSS_V6 (1280 - 60)

enum tcp_flags {
	TCP_FG_FIN = BIT(0),
	TCP_FG_SYN = BIT(1),
	TCP_FG_RST = BIT(2),
	TCP_FG_PSH = BIT(3),
	TCP_FG_ACK = BIT(4),
	TCP_FG_URG = BIT(5),
	TCP_FG_ECE = BIT(6),
	TCP_FG_CWR = BIT(7),
	TCP_FG_AE = BIT(8),
	TCP_FG_RESERVED_0 = BIT(9),
	TCP_FG_RESERVED_1 = BIT(10),
	TCP_FG_RESERVED_2 = BIT(11),
};


static inline uint16_t tcp_encode_offset_control(uint16_t offset, uint8_t control) {
	return (uint16_t)(((offset & 0x000Fu) << 12) |
					  (control & 0x0FFFu));
}

static inline void tcp_decode_offset_control(uint16_t value, uint16_t* offset, uint8_t* control) {
	if (offset) *offset = (value & 0xF000u) >> 12;
	if (control) *control = value & 0x0FFFu;
}

#endif