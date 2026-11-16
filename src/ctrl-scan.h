#ifndef _INC_ESP32_SCANNER_SCAN
#define _INC_ESP32_SCANNER_SCAN

#include "common.h"

#include <stdint.h>
#include <stddef.h>

#include <lwip/pbuf.h>

typedef struct {
	struct pbuf* packet_buffer;
	uint32_t cookie_entropy;
} scan_ctrl_t;


#endif