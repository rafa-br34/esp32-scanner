#ifndef _INC_ESP32_SCANNER_CONFIG
#define _INC_ESP32_SCANNER_CONFIG

#include <stdbool.h>
#include <stddef.h>

typedef enum {
	CFG_DB_LIST_ESPSCAN = 0,
	CFG_DB_LIST_ESPSCAN_BAK,
	CFG_DB_LIST_COUNT,
} cfg_db_list_t;

typedef enum {
	CFG_DB_STATUS_CLOSED = 0,
	CFG_DB_STATUS_OPEN,
	CFG_DB_STATUS_ERROR,
} cfg_db_status_t;

typedef enum {
	CFG_TYPE_ANY = 0,
	CFG_TYPE_STR,
} cfg_type_t;

typedef enum {
	CFG_KV_LIST_HOST_WIFI_SSID = 0,
	CFG_KV_LIST_HOST_WIFI_PASS,
	CFG_KV_LIST_COMMS_HOST_ADDR,
	CFG_KV_LIST_COMMS_HOST_PORT,
	CFG_KV_LIST_COMMS_HOST_KEY,
	__CFG_KV_LIST_COUNT, // NOLINT
} cfg_kv_list_t;

typedef struct cfg_db cfg_db_t;


cfg_db_t* configs_db_open(cfg_db_list_t db);
cfg_db_status_t configs_db_status(const cfg_db_t* cfg_db);
void configs_db_close(cfg_db_t* cfg_db);

// NVS key name of a config key, for logs and serial prompts.  NULL if invalid.
const char* configs_kv_name(cfg_kv_list_t key);

//
// Strings
//
bool configs_str_limits(cfg_kv_list_t key, size_t* min_size, size_t* max_size);
bool configs_str_validate(cfg_kv_list_t key, const char* value);
char* configs_str_get(cfg_kv_list_t key);
bool configs_str_set(cfg_kv_list_t key, const char* value);

// Releases memory returned by configs_str_get(); NULL is ignored.
void configs_free(const void* data);

#endif
