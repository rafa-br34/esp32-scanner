#ifndef _INC_ESP32_SCANNER_UART
#define _INC_ESP32_SCANNER_UART

#include "common.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <driver/uart.h>
#include <sdkconfig.h>

// @todo This whole thing deserves a rewrite.

/*
 * Defaults follow the console port, so `printf` output, ESP_LOG and the line
 * reader all land on the same wires. Point UART_PORT at another peripheral and
 * set UART_TX_GPIO / UART_RX_GPIO to use a second port instead.
 */
#if defined(CONFIG_ESP_CONSOLE_UART)
	#define UART_DEFAULT_PORT ((uart_port_t)CONFIG_ESP_CONSOLE_UART_NUM)
#else
	#define UART_DEFAULT_PORT UART_NUM_0
#endif

#if defined(CONFIG_ESP_CONSOLE_UART_BAUDRATE)
	#define UART_DEFAULT_BAUD_RATE CONFIG_ESP_CONSOLE_UART_BAUDRATE
#else
	#define UART_DEFAULT_BAUD_RATE 115200
#endif

/* Override board UART config here
#define UART_PORT      <uart_port_t>
#define UART_BAUD_RATE <bps>
#define UART_TX_GPIO   <gpio>
#define UART_RX_GPIO   <gpio>
// */

#ifndef UART_PORT
	#define UART_PORT UART_DEFAULT_PORT
#endif

#ifndef UART_BAUD_RATE
	#define UART_BAUD_RATE UART_DEFAULT_BAUD_RATE
#endif

#ifndef UART_TX_GPIO
	#define UART_TX_GPIO UART_PIN_NO_CHANGE
#endif

#ifndef UART_RX_GPIO
	#define UART_RX_GPIO UART_PIN_NO_CHANGE
#endif


void uart_init(void);

size_t uart_write(const void* data, size_t size);

void uart_print(const char* text);
void uart_printf(const char* format, ...) __attribute__((format(printf, 1, 2)));

size_t uart_read(void* data, size_t size, uint32_t timeout);
size_t uart_read_line(char* buffer, size_t size, uint32_t timeout);
size_t uart_read_line_echo(char* buffer, size_t size, uint32_t timeout);
size_t uart_available(void);

// -1 Unanswered
// 0 No
// 1 Yes
int uart_prompt_yesno(uint32_t timeout);

void uart_drain(void);
void uart_discard_input(void);


#endif
