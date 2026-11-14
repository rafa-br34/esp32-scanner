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
		#include <driver/gpio.h>
	#endif


	#define LED_BRIGHTNESS_FULL 255U

	#if LED_TYPE == LED_TYPE_WS2812
		// One RMT tick is 100 ns, the unit the WS2812 timings below are given in.
		#define LED_WS2812_RESOLUTION_HZ 10000000U
		#define LED_WS2812_T0H_TICKS     4   // 400 ns high
		#define LED_WS2812_T0L_TICKS     9   // 900 ns low
		#define LED_WS2812_T1H_TICKS     8   // 800 ns high
		#define LED_WS2812_T1L_TICKS     5   // 500 ns low
		#define LED_WS2812_RESET_US      300 // latch time the strip needs between frames
		#define LED_WS2812_TX_TIMEOUT_MS 100
		#define LED_WS2812_QUEUE_DEPTH   4
	#endif


static bool s_led_initialized;
static uint8_t s_led_brightness = LED_BRIGHTNESS_FULL;
static uint8_t s_led_color[3]; // last requested colour, before brightness scaling

	#if LED_TYPE == LED_TYPE_WS2812
static rmt_channel_handle_t s_led_channel;
static rmt_encoder_handle_t s_led_encoder;
	#endif


static uint8_t led_scale(uint8_t value) {
	return (uint8_t)(((uint16_t)value * s_led_brightness) / LED_BRIGHTNESS_FULL);
}

	#if LED_TYPE == LED_TYPE_WS2812
// WS2812 pixels clock their bytes in GRB order, most significant bit first.
static esp_err_t led_write(uint8_t red, uint8_t green, uint8_t blue) {
	const uint8_t grb[3] = {green, red, blue};
	rmt_transmit_config_t transmit_config = {
		.loop_count = 0,
	};

	esp_err_t err = rmt_transmit(s_led_channel, s_led_encoder, grb, sizeof(grb), &transmit_config);
	if (err != ESP_OK) {
		return err;
	}

	err = rmt_tx_wait_all_done(s_led_channel, LED_WS2812_TX_TIMEOUT_MS);
	if (err != ESP_OK) {
		return err;
	}

	// Hold the line low so the strip latches the frame instead of chaining the
	// next one onto it.
	esp_rom_delay_us(LED_WS2812_RESET_US);
	return ESP_OK;
}
	#else
static esp_err_t led_write(uint8_t red, uint8_t green, uint8_t blue) {
	bool lit = (red | green | blue) != 0;
	return gpio_set_level(LED_GPIO, (uint32_t)(lit ? LED_ACTIVE_LEVEL : !LED_ACTIVE_LEVEL));
}
	#endif

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG macros expand into deeply nested blocks
static void led_render(void) {
	if (!s_led_initialized) {
		return;
	}

	esp_err_t err = led_write(led_scale(s_led_color[0]), led_scale(s_led_color[1]), led_scale(s_led_color[2]));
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
		// Release the channel so a later led_init() retry starts from scratch.
		rmt_del_channel(s_led_channel);
		s_led_channel = NULL;
		return err;
	}

	return rmt_enable(s_led_channel);
}
	#else
static esp_err_t led_init_static(void) {
	gpio_config_t config = {
		.pin_bit_mask = 1ULL << LED_GPIO,
		.mode = GPIO_MODE_OUTPUT,
		.pull_up_en = GPIO_PULLUP_DISABLE,
		.pull_down_en = GPIO_PULLDOWN_DISABLE,
		.intr_type = GPIO_INTR_DISABLE,
	};

	return gpio_config(&config);
}
	#endif


// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG macros expand into deeply nested blocks
void led_init(void) {
	if (s_led_initialized) {
		return;
	}

	#if LED_TYPE == LED_TYPE_WS2812
	esp_err_t err = led_init_ws2812();
	#else
	esp_err_t err = led_init_static();
	#endif

	if (err != ESP_OK) {
		ESP_LOGE(LOG_TAG, "Failed to initialise the LED on GPIO %d: %s", LED_GPIO, esp_err_to_name(err));
		return;
	}

	s_led_initialized = true;
	led_render();
	ESP_LOGI(LOG_TAG, "Initialized LED");
}

void led_set_color(uint8_t red, uint8_t green, uint8_t blue) {
	s_led_color[0] = red;
	s_led_color[1] = green;
	s_led_color[2] = blue;
	led_render();
}

void led_set_brightness(uint8_t brightness) {
	s_led_brightness = brightness;
	led_render();
}

uint8_t led_get_brightness(void) {
	return s_led_brightness;
}

void led_off(void) {
	led_set_color(0, 0, 0);
}

#endif
