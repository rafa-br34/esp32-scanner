#ifndef TEST_ESP_IDF_ESP_LOG_H
#define TEST_ESP_IDF_ESP_LOG_H

/* The firmware logs through the IDF; native tests do not need the output. */
#define ESP_LOGE(tag, fmt, ...) ((void)0)
#define ESP_LOGW(tag, fmt, ...) ((void)0)
#define ESP_LOGI(tag, fmt, ...) ((void)0)
#define ESP_LOGD(tag, fmt, ...) ((void)0)
#define ESP_LOGV(tag, fmt, ...) ((void)0)

#endif
