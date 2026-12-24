#ifndef _INC_ESP32_SCANNER_CONTROL_LOOP
#define _INC_ESP32_SCANNER_CONTROL_LOOP

#include "common.h"
#include "comms-channel.h"
#include "comms-protocol.h"

#include <stdbool.h>

/*
 * Control state machine.
 *
 * One task owns the channel lifecycle, receives protobuf envelopes, starts
 * and stops scans, queues scan results and sends status/config responses.
 * While the channel is down the loop keeps waiting for the channel transport
 * to reconnect; a new session resets per-connection state.
 */

// Starts the control task and takes ownership of the channel lifecycle.
bool control_loop_start(const comms_channel_config_t* config);
void control_loop_stop(void);
bool control_loop_running(void);

// Thread-safe, non-blocking producer entry for the scan RX worker.
// Entries are queued into the next ScanResponse; dropped if the queue is full.
void control_loop_tx_host_entry(const HostEntry* host_entry);
// True while the result queue has room for another burst from the scan RX.
bool control_loop_host_queue_has_room(void);

#endif
