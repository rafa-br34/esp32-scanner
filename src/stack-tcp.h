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
	uint16_t hdrsize_and_flags; // AKA data offset and flags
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
	TCP_FG_FIN = _SCN_BIT(0),
	TCP_FG_SYN = _SCN_BIT(1),
	TCP_FG_RST = _SCN_BIT(2),
	TCP_FG_PSH = _SCN_BIT(3),
	TCP_FG_ACK = _SCN_BIT(4),
	TCP_FG_URG = _SCN_BIT(5),
	TCP_FG_ECE = _SCN_BIT(6),
	TCP_FG_CWR = _SCN_BIT(7),
	TCP_FG_AE = _SCN_BIT(8),
	TCP_FG_RESERVED_0 = _SCN_BIT(9),
	TCP_FG_RESERVED_1 = _SCN_BIT(10),
	TCP_FG_RESERVED_2 = _SCN_BIT(11),
};

#define TCP_ENCODE_HDRSIZE_AND_FLAGS(hdrsize, flags) ((uint16_t)((((hdrsize) & 0x000Fu) << 12) | ((control) & 0x0FFFu)))
#define TCP_DECODE_HDRSIZE(offset_and_flags)         (uint8_t)(((offset_and_flags) & 0xF000u) >> 12)
#define TCP_DECODE_FLAGS(offset_and_flags)           (uint16_t)((offset_and_flags) & 0x0FFFu)

#endif