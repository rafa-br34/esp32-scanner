#ifndef TEST_ESP_IDF_FREERTOS_TASK_H
#define TEST_ESP_IDF_FREERTOS_TASK_H

#include "FreeRTOS.h"

#ifdef __cplusplus
extern "C" {
#endif

TaskHandle_t xTaskGetCurrentTaskHandle(void);
TickType_t xTaskGetTickCount(void);
void vTaskDelay(TickType_t ticks);
BaseType_t xTaskCreate(
	TaskFunction_t task_function,
	const char* name,
	uint32_t stack_depth,
	void* parameters,
	UBaseType_t priority,
	TaskHandle_t* created_task
);
void vTaskDelete(TaskHandle_t task);
void xTaskNotifyGive(TaskHandle_t task);
uint32_t ulTaskNotifyTake(BaseType_t clear_count_on_exit, TickType_t wait_ticks);

#ifdef __cplusplus
}
#endif

#endif
