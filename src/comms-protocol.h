#ifndef _INC_ESP32_SCANNER_PROTOCOL
#define _INC_ESP32_SCANNER_PROTOCOL

#include "common.h"
#include "comms-channel.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp32_scanner.pb.h"

#define PROTOCOL_VERSION          1
#define PROTOCOL_MESSAGE_MAX_SIZE COMMS_CHANNEL_MSG_MAX

/*
 * Stateless protobuf wire codec: one Envelope <-> one plaintext buffer.
 *
 * Encoding and decoding do not do any I/O, encryption, allocation or task
 * management.  The caller owns the envelope structs and the buffers.  The
 * protocol version is carried by the Envelope and validated by the control
 * loop, so an invalid version can still be answered with an error response.
 */

bool protocol_encode_envelope(
	const Envelope* envelope,
	void* buffer,
	size_t buffer_size,
	size_t* out_size
);

// Zeroes *envelope before decoding.  Returns false when the payload is not a
// single valid Envelope or does not fit *envelope.
bool protocol_decode_envelope(
	const void* buffer,
	size_t buffer_size,
	Envelope* envelope
);

#endif
