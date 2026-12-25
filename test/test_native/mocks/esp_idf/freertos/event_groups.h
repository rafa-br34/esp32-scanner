#ifndef TEST_ESP_IDF_FREERTOS_EVENT_GROUPS_H
#define TEST_ESP_IDF_FREERTOS_EVENT_GROUPS_H

#include "FreeRTOS.h"

#ifdef __cplusplus
extern "C" {
#endif

EventGroupHandle_t xEventGroupCreate(void);
void vEventGroupDelete(EventGroupHandle_t group);
EventBits_t xEventGroupSetBits(EventGroupHandle_t group, EventBits_t bits);
EventBits_t xEventGroupClearBits(EventGroupHandle_t group, EventBits_t bits);
EventBits_t xEventGroupGetBits(EventGroupHandle_t group);
EventBits_t xEventGroupWaitBits(
	EventGroupHandle_t group,
	EventBits_t bits_to_wait,
	BaseType_t clear_on_exit,
	BaseType_t wait_for_all,
	TickType_t wait_ticks
);

#ifdef __cplusplus
}
#endif

#endif
