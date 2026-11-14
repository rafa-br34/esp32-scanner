#ifndef _INC_ESP32_SCANNER_INTERNET_CHECKSUM
#define _INC_ESP32_SCANNER_INTERNET_CHECKSUM

#include <stddef.h>
#include <stdint.h>

// Returns the checksum in network order
uint16_t internet_checksum_quick(const void* msg_data, size_t msg_length);
uint32_t internet_checksum_process(const void* msg_data, size_t msg_length, uint32_t checksum);
// Returns the checksum in network order
uint16_t internet_checksum_finalize(uint32_t checksum);

#endif