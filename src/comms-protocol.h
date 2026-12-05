#ifndef _INC_ESP32_SCANNER_PROTOCOL
#define _INC_ESP32_SCANNER_PROTOCOL

#include "common.h"
#include "comms-channel.h"

#include "esp32_scanner.pb.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Control protocol: protobuf envelopes over the control channel.
 *
 * The channel already delimits a frame, so one message is
 *
 *     <u32 msg_index><u8 ciphertext[]><u8 tag[16]>
 *
 * msg_index is the lower 32 bits of the XChaCha20-Poly1305 nonce in big-endian,
 * ciphertext is the encrypted Envelope and msg_index itself is authenticated as
 * associated data. The 24-byte nonce is
 *
 *     <16-byte salt><u32 counter><u8 direction><u8[3] zero>
 *
 * where the salt is the sender's own session salt (the channel hands out one
 * per side) and direction is 1 for device-to-host, 2 for host-to-device.
 * XChaCha20 hashes the salt into a per-session subkey, so counters may restart
 * at 0 on every connection without ever repeating a nonce, and a replayed salt
 * can only break a session: it can never make a sender reuse one. Demanding the
 * next counter value in order is the whole replay defence.
 *
 * Rekey is armed, not applied: the device keeps decrypting with both the old
 * and the new key until a frame authenticates with the new one, and only then
 * switches. A host must accept replies under either key until it has seen one
 * under the new key.
 */

#define PROTOCOL_VERSION    1
#define PROTOCOL_KEY_SIZE   32
#define PROTOCOL_INDEX_SIZE 4
#define PROTOCOL_TAG_SIZE   16

#define PROTOCOL_FRAME_MAX   COMMS_CHANNEL_MSG_MAX
#define PROTOCOL_PAYLOAD_MAX (PROTOCOL_FRAME_MAX - PROTOCOL_INDEX_SIZE - PROTOCOL_TAG_SIZE)

typedef struct {
	uint8_t key_curr[PROTOCOL_KEY_SIZE];
	uint8_t key_next[PROTOCOL_KEY_SIZE]; // Armed rekey from a previous boot, all zeros = none
	const char* host_addr;
	uint16_t host_port;
} protocol_config_t;

bool protocol_init(const protocol_config_t* config);
void protocol_deinit(void);
bool protocol_is_running(void);

// Sends one ScanResponse describing the current state, draining up to the
// schema's host_entries into it. request_id is echoed, 0 means unsolicited.
bool protocol_tx_status(uint32_t request_id, bool final_batch);

// Queues one scan result for the next ScanResponse. Never blocks: entries are
// dropped when the queue is full.
void protocol_tx_host_entry(const HostEntry* host_entry);

#endif
