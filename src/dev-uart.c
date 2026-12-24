#include "dev-uart.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <driver/uart_vfs.h>
#include <esp_log.h>


#define UART_RX_BUFFER_SIZE     1024
#define UART_TX_BUFFER_SIZE     1024
#define UART_DRAIN_TIMEOUT_MS   1000
#define UART_PRINTF_BUFFER_SIZE 128

#define UART_BACKSPACE 0x08
#define UART_DELETE    0x7F

#define UART_YESNO_BUFFER_SIZE 8


static bool s_uart_initialized;
static bool s_lead_lf;


// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_ERROR_CHECK and ESP_LOGI expand into deeply nested blocks
void uart_init(void) {
	if (s_uart_initialized) {
		return;
	}

	const uart_config_t config = {
		.baud_rate = UART_BAUD_RATE,
		.data_bits = UART_DATA_8_BITS,
		.parity = UART_PARITY_DISABLE,
		.stop_bits = UART_STOP_BITS_1,
		.flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
		.source_clk = UART_SCLK_DEFAULT,
	};

	ESP_ERROR_CHECK(uart_param_config(UART_PORT, &config));
	ESP_ERROR_CHECK(uart_set_pin(UART_PORT, UART_TX_GPIO, UART_RX_GPIO, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));
	ESP_ERROR_CHECK(uart_driver_install(UART_PORT, UART_RX_BUFFER_SIZE, UART_TX_BUFFER_SIZE, 0, NULL, 0));

	// Hand stdio to the driver: with it, reads block until data arrives instead
	// of returning EOF on an empty FIFO, and writes queue on the TX ring buffer.
	uart_vfs_dev_use_driver(UART_PORT);
	uart_vfs_dev_port_set_rx_line_endings(UART_PORT, ESP_LINE_ENDINGS_CRLF);
	uart_vfs_dev_port_set_tx_line_endings(UART_PORT, ESP_LINE_ENDINGS_CRLF);

	s_uart_initialized = true;
	ESP_LOGI(LOG_TAG, "UART%d ready at %d bps", UART_PORT, UART_BAUD_RATE);
}

size_t uart_write(const void* data, size_t size) {
	if (!s_uart_initialized || data == NULL || size == 0)
		return 0;


	const int written = uart_write_bytes(UART_PORT, data, size);
	return written > 0 ? (size_t)written : 0;
}

void uart_print(const char* text) {
	if (text != NULL)
		uart_write(text, strlen(text));
}

void uart_printf(const char* format, ...) {
	if (!s_uart_initialized || format == NULL)
		return;

	va_list arguments;
	va_start(arguments, format);

	va_list measure_arguments;
	va_copy(measure_arguments, arguments);
	// NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	const int needed = vsnprintf(NULL, 0, format, measure_arguments);
	va_end(measure_arguments);

	if (needed <= 0) {
		va_end(arguments);
		return;
	}

	char stack_buffer[UART_PRINTF_BUFFER_SIZE];
	char* output = stack_buffer;
	size_t capacity = sizeof(stack_buffer);

	if ((size_t)needed >= capacity) {
		char* heap_buffer = malloc((size_t)needed + 1);
		if (heap_buffer != NULL) {
			output = heap_buffer;
			capacity = (size_t)needed + 1;
		}
	}

	// NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
	vsnprintf(output, capacity, format, arguments);
	va_end(arguments);

	const size_t length = strnlen(output, capacity - 1);
	uart_write(output, length);

	if (output != stack_buffer)
		free(output);
}

size_t uart_read(void* data, size_t size, uint32_t timeout) {
	if (!s_uart_initialized || data == NULL || size == 0)
		return 0;

	const int read = uart_read_bytes(UART_PORT, data, size, timeout ? pdMS_TO_TICKS(timeout) : portMAX_DELAY);
	return read > 0 ? (size_t)read : 0;
}

size_t uart_available(void) {
	size_t length = 0;

	if (!s_uart_initialized || uart_get_buffered_data_len(UART_PORT, &length) != ESP_OK)
		return 0;

	return length;
}

typedef enum {
	UART_CHARACTER_APPEND,
	UART_CHARACTER_IGNORE,
	UART_CHARACTER_BACKSPACE,
	UART_CHARACTER_END,
} uart_character_kind;

static uart_character_kind uart_classify_character(uint8_t character) {
	if (character == '\r' || character == '\n')
		return UART_CHARACTER_END;

	if (character == UART_BACKSPACE || character == UART_DELETE)
		return UART_CHARACTER_BACKSPACE;

	if (character < 0x20)
		return UART_CHARACTER_IGNORE;

	return UART_CHARACTER_APPEND;
}

static size_t uart_erase_last_character(char* buffer, size_t length, bool echo) {
	if (length == 0)
		return 0;

	buffer[--length] = '\0';

	if (echo)
		uart_print("\b \b");

	return length;
}

static size_t uart_read_line_internal(char* buffer, size_t size, bool echo, uint32_t timeout) {
	if (!s_uart_initialized || buffer == NULL || size == 0)
		return 0;

	size_t length = 0;
	bool terminated = false;

	while (length + 1 < size) {
		uint8_t character;

		if (uart_read(&character, 1, timeout) == 0) {
			break;
		}

		if (s_lead_lf) {
			s_lead_lf = false;

			if (character == '\n') {
				continue;
			}
		}

		const uart_character_kind kind = uart_classify_character(character);

		if (kind == UART_CHARACTER_END) {
			terminated = true;
			s_lead_lf = character == '\r';
			break;
		}

		if (kind == UART_CHARACTER_BACKSPACE) {
			length = uart_erase_last_character(buffer, length, echo);
			continue;
		}

		if (kind == UART_CHARACTER_APPEND) {
			buffer[length++] = (char)character;

			if (echo) {
				uart_write(&character, 1);
			}
		}
	}

	buffer[length] = '\0';

	if (echo && terminated) {
		uart_print("\r\n");
	}

	return length;
}

size_t uart_read_line(char* buffer, size_t size, uint32_t timeout) {
	return uart_read_line_internal(buffer, size, false, timeout);
}

size_t uart_read_line_echo(char* buffer, size_t size, uint32_t timeout) {
	return uart_read_line_internal(buffer, size, true, timeout);
}

int uart_prompt_yesno(uint32_t timeout) {
	char answer[UART_YESNO_BUFFER_SIZE];

	const size_t length = uart_read_line_echo(answer, sizeof(answer), timeout);
	if (length == 0)
		return -1;

	// An overlong answer leaves the rest of the line behind, which the next read
	// would otherwise see as input.
	if (length == sizeof(answer) - 1)
		uart_discard_input();

	return (tolower((unsigned char)answer[0]) == 'y');
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOGW expands into deeply nested blocks
void uart_drain(void) {
	if (!s_uart_initialized) {
		return;
	}

	const esp_err_t err = uart_wait_tx_done(UART_PORT, pdMS_TO_TICKS(UART_DRAIN_TIMEOUT_MS));
	if (err != ESP_OK) {
		ESP_LOGW(LOG_TAG, "UART TX still busy after %d ms", UART_DRAIN_TIMEOUT_MS);
	}
}

void uart_discard_input(void) {
	if (!s_uart_initialized) {
		return;
	}

	ESP_ERROR_CHECK_WITHOUT_ABORT(uart_flush_input(UART_PORT));
	s_lead_lf = false;
}
