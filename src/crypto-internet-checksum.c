#include <stddef.h>
#include <stdint.h>


uint32_t internet_checksum_process(const void* msg_data, size_t msg_size, uint32_t checksum) {
	const uint8_t* ptr = (uint8_t*)msg_data;

	while (msg_size > 1) {
		checksum += *(uint16_t*)ptr;
		msg_size -= 2;
		ptr += 2;
	}

	if (msg_size)
		checksum += *(uint8_t*)ptr;

	return checksum;
}

uint16_t internet_checksum_finalize(uint32_t checksum) {
	while (checksum >> 16)
		checksum = (checksum & 0xFFFF) + (checksum >> 16);

	return (uint16_t)(~checksum & 0xFFFF);
}


uint16_t internet_checksum_quick(const void* msg_data, size_t msg_size) {
	uint32_t checksum = 0;
	const uint8_t* ptr = (uint8_t*)msg_data;

	while (msg_size > 1) {
		checksum += *(uint16_t*)ptr;
		msg_size -= 2;
		ptr += 2;
	}

	if (msg_size)
		checksum += *(uint8_t*)ptr;

	while (checksum >> 16)
		checksum = (checksum & 0xFFFF) + (checksum >> 16);

	return (uint16_t)(~checksum & 0xFFFF);
}