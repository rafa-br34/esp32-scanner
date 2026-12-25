#ifndef TEST_ESP_IDF_ARPA_INET_H
#define TEST_ESP_IDF_ARPA_INET_H

#if defined(_WIN32)
#include <sys/socket.h>
#else
#include_next <arpa/inet.h>
#endif

#endif
