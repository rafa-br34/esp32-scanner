#ifndef _INC_ESP32_SCANNER_LED
#define _INC_ESP32_SCANNER_LED

#include "common.h"

#include <stdint.h>
#include <stddef.h>
#include <sdkconfig.h>

/*
 * The LED flavour is picked at preprocessor time because boards without an
 * addressable LED must not pull in the RMT driver, so these are plain macros
 * rather than an enum: `#if LED_TYPE == LED_TYPE_WS2812` is only meaningful
 * for macros. The API below is only compiled in when the LED is enabled;
 * otherwise no-op macros keep callers compiling unchanged.
 */
#define LED_TYPE_STATIC 0
#define LED_TYPE_WS2812 1

#ifndef LED_ENABLE
	#define LED_ENABLE 1
#endif

/* Override board LED config here
#define LED_GPIO               8
#define LED_TYPE               LED_TYPE_STATIC
#define LED_ACTIVE_LEVEL       1   // LED_TYPE_STATIC only: 1 = high turns it on
#define LED_STATIC_PWM_FREQ_HZ 5000 // LED_TYPE_STATIC only
// */


#if LED_ENABLE == 1
	#if !defined(LED_GPIO) && !defined(LED_TYPE)
		#if defined(CONFIG_IDF_TARGET_ESP32C6)
			#define LED_GPIO 8
			#define LED_TYPE LED_TYPE_WS2812
		#elif defined(CONFIG_IDF_TARGET_ESP32C3)
			#define LED_GPIO 8
			#define LED_TYPE LED_TYPE_WS2812
		#elif defined(CONFIG_IDF_TARGET_ESP32S3)
			#define LED_GPIO 48
			#define LED_TYPE LED_TYPE_WS2812
		#elif defined(CONFIG_IDF_TARGET_ESP32S2)
			#define LED_GPIO 18
			#define LED_TYPE LED_TYPE_WS2812
		#elif defined(CONFIG_IDF_TARGET_ESP32H2)
			#define LED_GPIO 8
			#define LED_TYPE LED_TYPE_WS2812
		#elif defined(CONFIG_IDF_TARGET_ESP32)
			#define LED_GPIO 2
			#define LED_TYPE LED_TYPE_STATIC
		#else
			#error "No built-in LED configuration defined for this ESP32 target. Use LED_GPIO & LED_TYPE to override"
		#endif
	#endif

	#if !defined(LED_GPIO) || !defined(LED_TYPE)
		#error "Board LED configuration is incomplete: define both LED_GPIO and LED_TYPE, or neither"
	#endif

	#if LED_TYPE != LED_TYPE_STATIC && LED_TYPE != LED_TYPE_WS2812
		#error "Unsupported LED_TYPE. Use LED_TYPE_STATIC or LED_TYPE_WS2812"
	#endif

	#ifndef LED_ACTIVE_LEVEL
		#define LED_ACTIVE_LEVEL 1
	#endif

	#ifndef LED_STATIC_PWM_FREQ_HZ
		#define LED_STATIC_PWM_FREQ_HZ 5000
	#endif

typedef struct {
	uint8_t r, g, b;
	uint32_t delay_us;
} led_rgb_seq_t;

typedef struct {
	uint8_t brightness;
	uint32_t delay_us;
} led_static_seq_t;

void led_init(void);
void led_rgb_set_color(uint8_t r, uint8_t g, uint8_t b);
void led_rgb_set_color_brightness(uint8_t r, uint8_t g, uint8_t b, uint8_t brightness);
void led_rgb_set_sequence(const led_rgb_seq_t* seq_val, size_t seq_size);
void led_static_set_state(uint8_t brightness);
void led_static_set_sequence(const led_static_seq_t* seq_val, size_t seq_size);
void led_off(void);

#else
	#define led_init()                                            ((void)0)
	#define led_rgb_set_color(red, green, blue)                   ((void)(red), (void)(green), (void)(blue))
	#define led_rgb_set_color_brightness(red, green, blue, value) ((void)(red), (void)(green), (void)(blue), (void)(value))
	#define led_rgb_set_sequence(seq_val, seq_size)               ((void)(seq_val), (void)(seq_size))
	#define led_static_set_state(value)                           ((void)(value))
	#define led_static_set_sequence(seq_val, seq_size)            ((void)(seq_val), (void)(seq_size))
	#define led_off()                                             ((void)0)
#endif


#endif
