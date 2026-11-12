#ifndef _INC_XXHASH32
#define _INC_XXHASH32

#include <stddef.h>
#include <stdint.h>

uint32_t xxhash32_digest(size_t msg_size, void* msg_data, uint32_t seed);

#endif