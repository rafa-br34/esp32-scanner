#ifndef TEST_ESP_IDF_FREERTOS_H
#define TEST_ESP_IDF_FREERTOS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t TickType_t;
typedef long BaseType_t;
typedef unsigned long UBaseType_t;
typedef uint32_t EventBits_t;
typedef void* TaskHandle_t;
typedef void* SemaphoreHandle_t;
typedef void* QueueHandle_t;
typedef void* EventGroupHandle_t;
typedef void (*TaskFunction_t)(void*);

typedef struct {
	int count;
	int is_mutex;
} StaticSemaphore_t;

typedef struct {
	int unused;
} portMUX_TYPE;

#define portMUX_INITIALIZER_UNLOCKED {0}
#define portMAX_DELAY ((TickType_t)0xFFFFFFFFu)
#define pdTRUE ((BaseType_t)1)
#define pdFALSE ((BaseType_t)0)
#define pdPASS (pdTRUE)
#define pdFAIL (pdFALSE)
#define portTICK_PERIOD_MS 1
#define pdMS_TO_TICKS(ms) ((TickType_t)(ms))
#define portENTER_CRITICAL(lock) ((void)(lock))
#define portEXIT_CRITICAL(lock) ((void)(lock))

#ifdef __cplusplus
}
#endif

#endif
