#include <stdint.h>

#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

#include "ctrl-status.h"
#include "dev-led.h"

static ctrl_status_t s_curr_status = __CTRL_STATUS_COUNT;
static StaticSemaphore_t s_status_mutex_storage;
static SemaphoreHandle_t s_status_mutex;
static portMUX_TYPE s_status_init_lock = portMUX_INITIALIZER_UNLOCKED;

typedef struct {
	struct {
		uint8_t brightness;
	} led_static;
	struct {
		uint8_t r, g, b;
	} led_rgb;
} status_config_t;


const status_config_t STATUS_LIST[] = {
	[CTRL_STATUS_SYS_INIT] = {
		.led_rgb = {LED_SCALE_COL_RGB(30, 60, 0)},
		.led_static = {32},
	},
	[CTRL_STATUS_SYS_RECONFIG] = {
		.led_rgb = {LED_SCALE_COL_RGB(60, 40, 0)},
		.led_static = {48},
	},
	[CTRL_STATUS_SYS_IDLE] = {
		.led_rgb = {LED_SCALE_COL_RGB(0, 30, 0)},
		.led_static = {16},
	},
	[CTRL_STATUS_SCAN_ONGOING] = {
		.led_rgb = {LED_SCALE_COL_RGB(0, 80, 60)},
		.led_static = {100},
	},
	[CTRL_STATUS_SCAN_RX] = {
		.led_rgb = {LED_SCALE_COL_RGB(120, 80, 0)},
		.led_static = {250},
	},
	[CTRL_STATUS_SYS_CONN_FAILED] = {
		.led_rgb = {LED_SCALE_COL_RGB(40, 0, 0)},
		.led_static = {200},
	},
};

static bool status_lock(void) {
	portENTER_CRITICAL(&s_status_init_lock);
	if (s_status_mutex == NULL)
		s_status_mutex = xSemaphoreCreateMutexStatic(&s_status_mutex_storage);

	portEXIT_CRITICAL(&s_status_init_lock);

	return s_status_mutex != NULL && xSemaphoreTake(s_status_mutex, portMAX_DELAY) == pdTRUE;
}

static void status_apply_locked(ctrl_status_t status) {
	if (s_curr_status == status)
		return;

	s_curr_status = status;

	const status_config_t stat_cfg = STATUS_LIST[status];

	led_rgb_set_color(stat_cfg.led_rgb.r, stat_cfg.led_rgb.g, stat_cfg.led_rgb.b);
	led_static_set_brightness(stat_cfg.led_static.brightness);
}

void status_curr_set(ctrl_status_t status) {
	if ((unsigned)status >= (unsigned)__CTRL_STATUS_COUNT || !status_lock())
		return;

	status_apply_locked(status);
	xSemaphoreGive(s_status_mutex);
}

ctrl_status_t status_curr_get(void) {
	return s_curr_status;
}

void status_scan_rx_notify(void) {
	if (!status_lock())
		return;

	if (s_curr_status == CTRL_STATUS_SCAN_ONGOING || s_curr_status == CTRL_STATUS_SCAN_RX)
		status_apply_locked(CTRL_STATUS_SCAN_RX);
	xSemaphoreGive(s_status_mutex);
}

void status_scan_rx_timeout(void) {
	if (!status_lock())
		return;

	if (s_curr_status == CTRL_STATUS_SCAN_RX)
		status_apply_locked(CTRL_STATUS_SCAN_ONGOING);
	xSemaphoreGive(s_status_mutex);
}
