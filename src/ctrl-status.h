#ifndef _INC_ESP32_SCANNER_STATUS
#define _INC_ESP32_SCANNER_STATUS


typedef enum {
	CTRL_STATUS_SYS_INIT,
	CTRL_STATUS_SYS_RECONFIG,
	CTRL_STATUS_SYS_IDLE,
	CTRL_STATUS_SYS_CONN_FAIL,
	CTRL_STATUS_SCAN_ONGOING,
	CTRL_STATUS_SCAN_RX,
	__CTRL_STATUS_COUNT // NOLINT
} ctrl_status_t;

void status_curr_set(ctrl_status_t status);
ctrl_status_t status_curr_get(void);

void status_scan_rx_notify(void);
void status_scan_rx_timeout(void);

#endif
