#ifndef _INC_ESP32_SCANNER_PROTOCOL
#define _INC_ESP32_SCANNER_PROTOCOL

#include "common.h"
#include "comms-channel.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp32_scanner.pb.h"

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
