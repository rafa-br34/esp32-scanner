#ifndef TEST_ESP_IDF_FREERTOS_QUEUE_H
#define TEST_ESP_IDF_FREERTOS_QUEUE_H

#include "FreeRTOS.h"

#ifdef __cplusplus
extern "C" {
#endif

QueueHandle_t xQueueCreate(UBaseType_t length, UBaseType_t item_size);
BaseType_t xQueueSend(QueueHandle_t queue, const void* item, TickType_t wait_ticks);
BaseType_t xQueueSendToBack(QueueHandle_t queue, const void* item, TickType_t wait_ticks);
BaseType_t xQueueReceive(QueueHandle_t queue, void* item, TickType_t wait_ticks);
BaseType_t xQueueReset(QueueHandle_t queue);
void vQueueDelete(QueueHandle_t queue);

#ifdef __cplusplus
}
#endif

#endif
