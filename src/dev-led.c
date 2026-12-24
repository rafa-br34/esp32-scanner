#include "dev-led.h"

#if LED_ENABLE == 1
	#include <stdbool.h>

	#include <esp_err.h>
	#include <esp_log.h>

	#if LED_TYPE == LED_TYPE_WS2812
		#include <driver/rmt_encoder.h>
		#include <driver/rmt_tx.h>
		#include <esp_rom_sys.h>
		#include <soc/soc_caps.h>
	#else
		#include <driver/ledc.h>
	#endif


	#define LED_BRIGHTNESS_FULL        255U
	#define LED_BRIGHTNESS_SCALE(x, b) (uint8_t)(((uint16_t)(x) * (uint16_t)(b)) / (LED_BRIGHTNESS_FULL))

	#if LED_TYPE == LED_TYPE_STATIC
		// 8-bit duty matches the 0..255 brightness range one to one.
		#define LED_STATIC_PWM_MODE       LEDC_LOW_SPEED_MODE
		#define LED_STATIC_PWM_TIMER      LEDC_TIMER_0
		#define LED_STATIC_PWM_CHANNEL    LEDC_CHANNEL_0
		#define LED_STATIC_PWM_RESOLUTION LEDC_TIMER_8_BIT
	#endif

	#if LED_TYPE == LED_TYPE_WS2812
		// One RMT tick is 100 ns, the unit the WS2812 timings below are given in.
		#define LED_WS2812_RESOLUTION_HZ 10000000U
		#define LED_WS2812_T0H_TICKS     4   // 400 ns high
		#define LED_WS2812_T1H_TICKS     8   // 800 ns high
		#define LED_WS2812_T0L_TICKS     9   // 900 ns low
		#define LED_WS2812_T1L_TICKS     5   // 500 ns low
		#define LED_WS2812_RESET_US      300 // latch time the strip needs between frames
		#define LED_WS2812_TX_TIMEOUT_MS 100
		#define LED_WS2812_QUEUE_DEPTH   4
	#endif


static bool s_led_initialized;
	#if LED_TYPE == LED_TYPE_WS2812
static rmt_channel_handle_t s_led_channel;
static rmt_encoder_handle_t s_led_encoder;
	#endif


	#if LED_TYPE == LED_TYPE_WS2812
static esp_err_t led_rgb_write(uint8_t r, uint8_t g, uint8_t b) {
	const uint8_t grb[3] = {g, r, b}; // WS2812 pixels clock their bytes in GRB order, most significant bit first.

	rmt_transmit_config_t transmit_config = {
		.loop_count = 0
	};
	esp_err_t err = rmt_transmit(s_led_channel, s_led_encoder, grb, sizeof(grb), &transmit_config);
	if (err != ESP_OK)
		return err;

	err = rmt_tx_wait_all_done(s_led_channel, LED_WS2812_TX_TIMEOUT_MS);
	if (err != ESP_OK)
		return err;

	esp_rom_delay_us(LED_WS2812_RESET_US);
	return ESP_OK;
}
	#else
static esp_err_t led_static_write(uint8_t brightness) {
	const uint32_t duty = LED_ACTIVE_LEVEL ? brightness : (LED_BRIGHTNESS_FULL - brightness);

	esp_err_t err = ledc_set_duty(LED_STATIC_PWM_MODE, LED_STATIC_PWM_CHANNEL, duty);
	if (err != ESP_OK)
		return err;

	return ledc_update_duty(LED_STATIC_PWM_MODE, LED_STATIC_PWM_CHANNEL);
}
	#endif

// NOLINTNEXTLINE(readability-function-cognitive-complexity) ESP_LOG*
static void led_set_state(uint8_t col_r, uint8_t col_g, uint8_t col_b, uint8_t static_val) {
	if (!s_led_initialized) {
		return;
	}

	#if LED_TYPE == LED_TYPE_WS2812
	esp_err_t err = led_rgb_write(col_r, col_g, col_b);
	_SCN_UNUSED(static_val);
	#else
	esp_err_t err = led_static_write(static_val);
	_SCN_UNUSED(col_r);
	_SCN_UNUSED(col_g);
	_SCN_UNUSED(col_b);
	#endif
	if (err != ESP_OK) {
		ESP_LOGE(LOG_TAG, "Failed to drive the LED: %s", esp_err_to_name(err));
	}
}

	#if LED_TYPE == LED_TYPE_WS2812
static esp_err_t led_init_ws2812(void) {
	rmt_tx_channel_config_t channel_config = {
		.clk_src = RMT_CLK_SRC_DEFAULT,
		.gpio_num = LED_GPIO,
		.mem_block_symbols = SOC_RMT_MEM_WORDS_PER_CHANNEL,
		.resolution_hz = LED_WS2812_RESOLUTION_HZ,
		.trans_queue_depth = LED_WS2812_QUEUE_DEPTH,
	};

	esp_err_t err = rmt_new_tx_channel(&channel_config, &s_led_channel);
	if (err != ESP_OK) {
		return err;
	}

	rmt_bytes_encoder_config_t encoder_config = {
		.bit0 = {
			.level0 = 1,
			.duration0 = LED_WS2812_T0H_TICKS,
			.level1 = 0,
			.duration1 = LED_WS2812_T0L_TICKS,
		},
		.bit1 = {
			.level0 = 1,
			.duration0 = LED_WS2812_T1H_TICKS,
			.level1 = 0,
			.duration1 = LED_WS2812_T1L_TICKS,
		},
		.flags.msb_first = 1,
	};

	err = rmt_new_bytes_encoder(&encoder_config, &s_led_encoder);
	if (err != ESP_OK) {
		rmt_del_channel(s_led_channel);
		s_led_channel = NULL;
		return err;
	}

	return rmt_enable(s_led_channel);
}
	#else
static esp_err_t led_init_static(void) {
	const ledc_timer_config_t timer_config = {
		.speed_mode = LED_STATIC_PWM_MODE,
		.duty_resolution = LED_STATIC_PWM_RESOLUTION,
		.timer_num = LED_STATIC_PWM_TIMER,
		.freq_hz = LED_STATIC_PWM_FREQ_HZ,
		.clk_cfg = LEDC_AUTO_CLK,
	};

	esp_err_t err = ledc_timer_config(&timer_config);
	if (err != ESP_OK)
		return err;

	const ledc_channel_config_t channel_config = {
		.gpio_num = LED_GPIO,
		.speed_mode = LED_STATIC_PWM_MODE,
		.channel = LED_STATIC_PWM_CHANNEL,
		.intr_type = LEDC_INTR_DISABLE,
		.timer_sel = LED_STATIC_PWM_TIMER,
		.duty = LED_ACTIVE_LEVEL ? 0 : LED_BRIGHTNESS_FULL,
		.hpoint = 0,
	};

	return ledc_channel_config(&channel_config);
}
	#endif


// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void led_init(void) {
	if (s_led_initialized)
		return;

	#if LED_TYPE == LED_TYPE_WS2812
	esp_err_t err = led_init_ws2812();
	#else
	esp_err_t err = led_init_static();
	#endif

	if (err != ESP_OK) {
		ESP_LOGE(LOG_TAG, "Failed to initialize the LED on GPIO %d: %s", LED_GPIO, esp_err_to_name(err));
		return;
	}

	s_led_initialized = true;
	led_set_state(0, 0, 0, 0);
	ESP_LOGI(LOG_TAG, "Initialized LED");
}

void led_rgb_set_color_brightness(uint8_t r, uint8_t g, uint8_t b, uint8_t brightness) {
	#if LED_TYPE == LED_TYPE_WS2812
	led_set_state(
		LED_BRIGHTNESS_SCALE(r, brightness),
		LED_BRIGHTNESS_SCALE(g, brightness),
		LED_BRIGHTNESS_SCALE(b, brightness),
		0
	);
	#else
	_SCN_UNUSED(r);
	_SCN_UNUSED(g);
	_SCN_UNUSED(b);
	_SCN_UNUSED(brightness);
	#endif
}

void led_rgb_set_color(uint8_t r, uint8_t g, uint8_t b) {
	#if LED_TYPE == LED_TYPE_WS2812
	led_set_state(r, g, b, 0);
	#else
	// A single LED has no colour: a colour write would just drive it dark
	_SCN_UNUSED(r);
	_SCN_UNUSED(g);
	_SCN_UNUSED(b);
	#endif
}

void led_static_set_brightness(uint8_t brightness) {
	#if LED_TYPE == LED_TYPE_STATIC
	led_set_state(0, 0, 0, brightness);
	#else
	// An addressable LED has no "static brightness": a write here would black it out
	_SCN_UNUSED(brightness);
	#endif
}


void led_off(void) {
	led_set_state(0, 0, 0, 0);
}

#endif
