#ifndef _INC_ESP32_SCANNER_LED
#define _INC_ESP32_SCANNER_LED

#include "common.h"

#include <stdint.h>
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
#define LED_GPIO <gpio>
#define LED_TYPE <led_type>
#define LED_ACTIVE_LEVEL <0|1>  // LED_TYPE_STATIC only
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

	/*
	 * Prepare the board LED. Idempotent: the first call configures the GPIO (or
	 * the RMT channel driving a WS2812 strip) and drives it to black.
	 */
	void led_init(void);

	/*
	 * Drive the LED to an unscaled RGB colour. Brightness is applied on top of
	 * it, so the value set here survives later led_set_brightness() calls.
	 * Blocks until an addressable LED has shifted the frame out.
	 */
	void led_set_color(uint8_t red, uint8_t green, uint8_t blue);

	/* Scale the LED output: 0 is off, 255 is the colour as requested. */
	void led_set_brightness(uint8_t brightness);

	/* Brightness currently applied to led_set_color() calls. */
	uint8_t led_get_brightness(void);

	/* Shorthand for led_set_color(0, 0, 0). */
	void led_off(void);
#else
	/* The interface stays callable when the LED is disabled at build time. */
	#define led_init()                      ((void)0)
	#define led_set_color(red, green, blue) ((void)(red), (void)(green), (void)(blue))
	#define led_set_brightness(brightness)  ((void)(brightness))
	#define led_get_brightness()            ((uint8_t)0)
	#define led_off()                       ((void)0)
#endif


#endif
