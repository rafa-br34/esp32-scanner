#include <cstdlib>

extern "C" {
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
}

/*
 * Small single-threaded FreeRTOS semaphore test double.  The control tests run
 * synchronously, so taking a semaphore never blocks: it reports whether the
 * lock was available.  Static storage is the semaphore object itself, matching
 * how the firmware uses xSemaphoreCreateMutexStatic().
 */

extern "C" SemaphoreHandle_t xSemaphoreCreateMutex(void) {
	StaticSemaphore_t* semaphore = static_cast<StaticSemaphore_t*>(std::calloc(1, sizeof(*semaphore)));
	if (semaphore != nullptr) {
		semaphore->count = 1;
		semaphore->is_mutex = 1;
	}
	return semaphore;
}

extern "C" SemaphoreHandle_t xSemaphoreCreateMutexStatic(StaticSemaphore_t* storage) {
	if (storage != nullptr) {
		storage->count = 1;
		storage->is_mutex = 1;
	}
	return storage;
}

extern "C" SemaphoreHandle_t xSemaphoreCreateBinary(void) {
	StaticSemaphore_t* semaphore = static_cast<StaticSemaphore_t*>(std::calloc(1, sizeof(*semaphore)));
	return semaphore;
}

extern "C" SemaphoreHandle_t xSemaphoreCreateBinaryStatic(StaticSemaphore_t* storage) {
	if (storage != nullptr) {
		storage->count = 0;
		storage->is_mutex = 0;
	}
	return storage;
}

extern "C" BaseType_t xSemaphoreTake(SemaphoreHandle_t handle, TickType_t) {
	StaticSemaphore_t* semaphore = static_cast<StaticSemaphore_t*>(handle);
	if (semaphore == nullptr || semaphore->count <= 0)
		return pdFALSE;
	semaphore->count--;
	return pdTRUE;
}

extern "C" BaseType_t xSemaphoreGive(SemaphoreHandle_t handle) {
	StaticSemaphore_t* semaphore = static_cast<StaticSemaphore_t*>(handle);
	if (semaphore == nullptr)
		return pdFALSE;
	if (semaphore->is_mutex)
		semaphore->count = 1;
	else
		semaphore->count++;
	return pdTRUE;
}

extern "C" void vSemaphoreDelete(SemaphoreHandle_t handle) {
	if (handle == nullptr)
		return;
	std::free(handle);
}
