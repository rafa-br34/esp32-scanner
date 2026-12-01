#ifndef _INC_ESP32_SCANNER_PROTOCOL
#define _INC_ESP32_SCANNER_PROTOCOL

#include <pb_common.h>
#include <pb_encode.h>
#include <pb_decode.h>

#include "esp32_scanner.pb.h"


void protocol_tx_host_entry(const HostEntry* host);


void protocol_encode_packet(void);

#endif