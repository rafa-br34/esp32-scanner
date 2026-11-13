#ifndef _INC_ESP32_SCANNER_XXHASH32
#define _INC_ESP32_SCANNER_XXHASH32

#include <stddef.h>
#include <stdint.h>

uint32_t xxhash32_digest(const void* msg_data, size_t msg_size, uint32_t seed);

#endif