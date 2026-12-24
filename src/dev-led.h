#ifndef _INC_ESP32_SCANNER_LED
#define _INC_ESP32_SCANNER_LED

#include "common.h"

#include <stdint.h>
#include <stddef.h>
#include <sdkconfig.h>

/*
 * The LED flavour is picked at preprocessor time.
 * Boards without an addressable LED must not pull in the RMT driver.
 * The API below is only compiled in when the LED is enabled;
 * otherwise no-op macros keep callers compiling unchanged.
 */
#define LED_TYPE_STATIC 0
#define LED_TYPE_WS2812 1

/* Override board LED config here
#define LED_ENABLE             1
#define LED_GPIO               8
#define LED_TYPE               LED_TYPE_STATIC
#define LED_ACTIVE_LEVEL       1    // LED_TYPE_STATIC only: 1 = high turns it on
#define LED_STATIC_PWM_FREQ_HZ 5000 // LED_TYPE_STATIC only
// */

#ifndef LED_ENABLE
	#define LED_ENABLE 1
#endif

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

	#if LED_TYPE == LED_TYPE_STATIC
		#ifndef LED_ACTIVE_LEVEL
			#define LED_ACTIVE_LEVEL 1
		#endif
		#ifndef LED_STATIC_PWM_FREQ_HZ
			#define LED_STATIC_PWM_FREQ_HZ 5000
		#endif
	#endif

	#if LED_TYPE == LED_TYPE_WS2812
		#define LED_INTENSITY_R  ((390u + 420u) / 2u)
		#define LED_INTENSITY_G  ((660u + 720u) / 2u)
		#define LED_INTENSITY_B  ((180u + 200u) / 2u)
		#define LED_INTENSITY_LO LED_INTENSITY_B
		#define LED_INTENSITY_HI LED_INTENSITY_G
	#else
		#define LED_INTENSITY_R  1u
		#define LED_INTENSITY_G  1u
		#define LED_INTENSITY_B  1u
		#define LED_INTENSITY_LO 1u
		#define LED_INTENSITY_HI 1u
	#endif

	#define LED_SCALE_COL_U32(v, i)    (((uint32_t)(v) * LED_INTENSITY_LO + (i) / 2u) / (i))
	#define LED_SCALE_COL(v, i)        (LED_SCALE_COL_U32(v, i) > 0xFFu ? 0xFFu : (uint8_t)LED_SCALE_COL_U32(v, i))
	#define LED_SCALE_COL_R(v)         LED_SCALE_COL(v, LED_INTENSITY_R)
	#define LED_SCALE_COL_G(v)         LED_SCALE_COL(v, LED_INTENSITY_G)
	#define LED_SCALE_COL_B(v)         LED_SCALE_COL(v, LED_INTENSITY_B)
	#define LED_SCALE_COL_RGB(r, g, b) LED_SCALE_COL_R(r), LED_SCALE_COL_G(g), LED_SCALE_COL_B(b)
	#define led_scale_rgb(r, g, b)     led_scale_r(r), led_scale_g(g), led_scale_b(b)

// These is mostly just here so clang-tidy doesn't complain about macro expansion
static inline __attribute__((always_inline)) uint8_t led_scale_r(uint8_t r) { return LED_SCALE_COL_R(r); }
static inline __attribute__((always_inline)) uint8_t led_scale_g(uint8_t g) { return LED_SCALE_COL_G(g); }
static inline __attribute__((always_inline)) uint8_t led_scale_b(uint8_t b) { return LED_SCALE_COL_B(b); }

void led_init(void);
void led_rgb_set_color(uint8_t r, uint8_t g, uint8_t b);
void led_rgb_set_color_brightness(uint8_t r, uint8_t g, uint8_t b, uint8_t brightness);
void led_static_set_brightness(uint8_t brightness);
void led_off(void);

#else
	#define LED_SCALE_COL_RGB(r, g, b)                   ((void)(r), (void)(g), (void)(b))
	#define led_scale_r(r)                               ((void)r)
	#define led_scale_g(g)                               ((void)g)
	#define led_scale_b(b)                               ((void)b)
	#define led_scale_rgb(r, g, b)                       ((void)(r), (void)(g), (void)(b))
	#define led_init()                                   ((void)0)
	#define led_rgb_set_color(r, g, b)                   ((void)(r), (void)(g), (void)(b))
	#define led_rgb_set_color_brightness(r, g, b, value) ((void)(r), (void)(g), (void)(b), (void)(value))
	#define led_static_set_brightness(value)             ((void)(value))
	#define led_off()                                    ((void)0)
#endif

#endif
