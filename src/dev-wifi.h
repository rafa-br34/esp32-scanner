#ifndef _INC_ESP32_SCANNER_WIFI
#define _INC_ESP32_SCANNER_WIFI

#include "common.h"

#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/task.h>

#include "stack-ethernet.h"
#include "stack-ip.h"

bool wifi_init_sta(const char* wifi_ssid, const char* wifi_pass, size_t retries);

void wifi_get_src_mac(eth_addr_t* mac_addr);
void wifi_get_dst_mac(eth_addr_t* mac_addr);

ipv4_addr_t wifi_get_src_ipv4(void);
ipv4_addr_t wifi_get_dst_ipv4(void);

#endif