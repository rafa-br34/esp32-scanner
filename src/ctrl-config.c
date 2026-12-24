#include "ctrl-config.h"

#include "common.h"
#include "dev-nvs.h"

#include <esp_err.h>
#include <esp_log.h>
#include <nvs.h>
#include <stdlib.h>
#include <string.h>

#define CFG_LEGACY_COMMS_HOST_KEY "comms_key_curr"


typedef struct {
	const char* db_name;
} cfg_db_desc_t;

typedef struct {
	size_t min_size;
	size_t max_size;
} cfg_str_limits_t;

typedef struct {
	const char* key_name;
	cfg_type_t type;
	cfg_str_limits_t type_str;
} cfg_kv_desc_t;

// Every namespace and key used by the firmware has exactly one entry here.
static const cfg_db_desc_t S_DB_TABLE[] = {
	[CFG_DB_LIST_ESPSCAN] = {.db_name = "espscan"},
	[CFG_DB_LIST_ESPSCAN_BAK] = {.db_name = "espscan-bak"},
};

static const cfg_kv_desc_t S_KV_TABLE[] = {
	[CFG_KV_LIST_HOST_WIFI_SSID] = {
		.key_name = "host_wifi_ssid",
		.type = CFG_TYPE_STR,
		.type_str = {.min_size = 0, .max_size = 32},
	},
	[CFG_KV_LIST_HOST_WIFI_PASS] = {
		.key_name = "host_wifi_pass",
		.type = CFG_TYPE_STR,
		.type_str = {.min_size = 0, .max_size = 64},
	},
	[CFG_KV_LIST_COMMS_HOST_ADDR] = {
		.key_name = "comms_host_addr",
		.type = CFG_TYPE_STR,
		.type_str = {.min_size = 1, .max_size = 64},
	},
	[CFG_KV_LIST_COMMS_HOST_PORT] = {
		.key_name = "comms_host_port",
		.type = CFG_TYPE_STR,
		.type_str = {.min_size = 1, .max_size = 5},
	},
	[CFG_KV_LIST_COMMS_HOST_KEY] = {
		.key_name = "comms_host_key",
		.type = CFG_TYPE_STR,
		.type_str = {.min_size = 64, .max_size = 64},
	}
};

_Static_assert(
	sizeof(S_DB_TABLE) / sizeof(S_DB_TABLE[0]) == CFG_DB_LIST_COUNT,
	"every config database needs a descriptor"
);
_Static_assert(
	sizeof(S_KV_TABLE) / sizeof(S_KV_TABLE[0]) == __CFG_KV_LIST_COUNT,
	"every config key needs a descriptor"
);

struct cfg_db {
	nvs_handle_t handle;
	cfg_db_status_t status;
};

static cfg_db_t* s_active_db;


static const cfg_db_desc_t* db_descriptor(cfg_db_list_t db_list) {
	if ((unsigned)db_list >= CFG_DB_LIST_COUNT)
		return NULL;

	const cfg_db_desc_t* desc = &S_DB_TABLE[db_list];
	if (desc->db_name == NULL)
		return NULL;

	return desc;
}

static const cfg_kv_desc_t* kv_descriptor(cfg_kv_list_t key, cfg_type_t type) {
	if ((unsigned)key >= __CFG_KV_LIST_COUNT)
		return NULL;

	const cfg_kv_desc_t* desc = &S_KV_TABLE[key];
	if (desc->key_name == NULL)
		return NULL;

	if (type != CFG_TYPE_ANY && desc->type != type)
		return NULL;

	return desc;
}

static bool active_db_is_open(void) {
	if (s_active_db != NULL && s_active_db->status == CFG_DB_STATUS_OPEN)
		return true;

	ESP_LOGE(LOG_TAG, "No config database is open");
	return false;
}

static bool string_fits(const cfg_kv_desc_t* desc, size_t length) {
	return length >= desc->type_str.min_size && length <= desc->type_str.max_size;
}


// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
cfg_db_t* configs_db_open(cfg_db_list_t db_list) {
	const cfg_db_desc_t* desc = db_descriptor(db_list);
	if (desc == NULL) {
		ESP_LOGE(LOG_TAG, "Invalid config database %d", (int)db_list);
		return NULL;
	}

	if (s_active_db != NULL) {
		ESP_LOGW(LOG_TAG, "Closing previously opened config database");
		configs_db_close(s_active_db);
	}

	cfg_db_t* cfg_db = calloc(1, sizeof(*cfg_db));
	if (cfg_db == NULL) {
		ESP_LOGE(LOG_TAG, "No memory to open config database %s", desc->db_name);
		return NULL;
	}

	cfg_db->status = CFG_DB_STATUS_CLOSED;

	const esp_err_t err = nvs_open(desc->db_name, NVS_READWRITE, &cfg_db->handle);
	if (err != ESP_OK) {
		ESP_LOGE(
			LOG_TAG,
			"Error (%s) opening config database %s",
			esp_err_to_name(err),
			desc->db_name
		);
		cfg_db->status = CFG_DB_STATUS_ERROR;
	}
	else {
		cfg_db->status = CFG_DB_STATUS_OPEN;
	}

	s_active_db = cfg_db;
	return cfg_db;
}

cfg_db_status_t configs_db_status(const cfg_db_t* cfg_db) {
	if (cfg_db == NULL)
		return CFG_DB_STATUS_CLOSED;

	return cfg_db->status;
}

void configs_db_close(cfg_db_t* cfg_db) {
	if (cfg_db == NULL)
		return;

	if (s_active_db == cfg_db)
		s_active_db = NULL;

	if (cfg_db->status == CFG_DB_STATUS_OPEN)
		nvs_close(cfg_db->handle);

	free(cfg_db);
}

const char* configs_kv_name(cfg_kv_list_t key) {
	const cfg_kv_desc_t* desc = kv_descriptor(key, CFG_TYPE_ANY);
	if (desc == NULL)
		return NULL;

	return desc->key_name;
}

bool configs_str_limits(cfg_kv_list_t key, size_t* min_size, size_t* max_size) {
	const cfg_kv_desc_t* desc = kv_descriptor(key, CFG_TYPE_STR);
	if (desc == NULL || desc->type != CFG_TYPE_STR)
		return false;

	if (min_size != NULL)
		*min_size = desc->type_str.min_size;
	if (max_size != NULL)
		*max_size = desc->type_str.max_size;

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
static char* configs_str_read_named(const cfg_kv_desc_t* desc, const char* key_name, esp_err_t* out_err) {
	size_t length = 0;
	esp_err_t err = nvs_get_str(s_active_db->handle, key_name, NULL, &length);

	*out_err = err;

	if (err != ESP_OK) {
		if (err != ESP_ERR_NVS_NOT_FOUND) {
			ESP_LOGW(
				LOG_TAG,
				"Failed to read %s: %s",
				key_name,
				esp_err_to_name(err)
			);
		}
		return NULL;
	}

	// nvs_get_str reports the size including the terminating NUL.
	if (length == 0 || !string_fits(desc, length - 1)) {
		ESP_LOGW(
			LOG_TAG,
			"Stored %s has %u bytes, expected %u..%u",
			key_name,
			length > 0 ? (unsigned)(length - 1) : 0u,
			(unsigned)desc->type_str.min_size,
			(unsigned)desc->type_str.max_size
		);
		return NULL;
	}

	char* value = malloc(length);
	if (value == NULL) {
		ESP_LOGE(LOG_TAG, "No memory to read %s", key_name);
		return NULL;
	}

	size_t read_length = length;
	err = nvs_get_str(s_active_db->handle, key_name, value, &read_length);
	if (err != ESP_OK) {
		*out_err = err;
		ESP_LOGW(
			LOG_TAG,
			"Failed to read %s: %s",
			key_name,
			esp_err_to_name(err)
		);
		free(value);
		return NULL;
	}

	return value;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
char* configs_str_get(cfg_kv_list_t key) {
	const cfg_kv_desc_t* desc = kv_descriptor(key, CFG_TYPE_STR);
	if (desc == NULL) {
		ESP_LOGE(LOG_TAG, "Invalid config key %d", (int)key);
		return NULL;
	}

	if (!active_db_is_open())
		return NULL;

	if (desc->type != CFG_TYPE_STR) {
		ESP_LOGE(LOG_TAG, "Config key %s is not a string", desc->key_name);
		return NULL;
	}

	esp_err_t err = ESP_OK;
	char* value = configs_str_read_named(desc, desc->key_name, &err);
	if (value != NULL || key != CFG_KV_LIST_COMMS_HOST_KEY || err != ESP_ERR_NVS_NOT_FOUND)
		return value;

	// The old firmware called the single PSK comms_key_curr. Move it to the
	// canonical comms_host_key name once, so existing devices keep working.
	char* legacy = configs_str_read_named(desc, CFG_LEGACY_COMMS_HOST_KEY, &err);
	if (legacy == NULL)
		return NULL;

	if (nvs_set_str(s_active_db->handle, desc->key_name, legacy) == ESP_OK &&
		nvs_commit(s_active_db->handle) == ESP_OK) {
		if (nvs_erase_key(s_active_db->handle, CFG_LEGACY_COMMS_HOST_KEY) == ESP_OK)
			nvs_commit(s_active_db->handle);
		else
			ESP_LOGW(LOG_TAG, "Unable to erase legacy %s after migration", CFG_LEGACY_COMMS_HOST_KEY);

		ESP_LOGI(
			LOG_TAG,
			"Migrated %s to %s",
			CFG_LEGACY_COMMS_HOST_KEY,
			desc->key_name
		);
	}
	else {
		ESP_LOGW(LOG_TAG, "Unable to migrate %s to %s", CFG_LEGACY_COMMS_HOST_KEY, desc->key_name);
	}

	return legacy;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool configs_str_validate(cfg_kv_list_t key, const char* value) {
	const cfg_kv_desc_t* desc = kv_descriptor(key, CFG_TYPE_STR);
	if (desc == NULL) {
		ESP_LOGE(LOG_TAG, "Invalid config key %d", (int)key);
		return false;
	}

	if (value == NULL)
		return false;

	const size_t length = strlen(value);
	if (!string_fits(desc, length))
		return false;

	return true;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity) - ESP_LOG* expands into deeply nested blocks
bool configs_str_set(cfg_kv_list_t key, const char* value) {
	const cfg_kv_desc_t* desc = kv_descriptor(key, CFG_TYPE_STR);
	if (desc == NULL) {
		ESP_LOGE(LOG_TAG, "Invalid config key %d", (int)key);
		return false;
	}

	if (!active_db_is_open())
		return false;

	if (desc->type != CFG_TYPE_STR) {
		ESP_LOGE(LOG_TAG, "Config key %s is not a string", desc->key_name);
		return false;
	}

	if (value == NULL) {
		ESP_LOGE(LOG_TAG, "Refusing to write a NULL value to %s", desc->key_name);
		return false;
	}

	const size_t length = strlen(value);
	if (!string_fits(desc, length)) {
		ESP_LOGE(
			LOG_TAG,
			"Value for %s has %u bytes, expected %u..%u",
			desc->key_name,
			(unsigned)length,
			(unsigned)desc->type_str.min_size,
			(unsigned)desc->type_str.max_size
		);
		return false;
	}

	esp_err_t err = nvs_set_str(s_active_db->handle, desc->key_name, value);
	if (err != ESP_OK) {
		ESP_LOGE(
			LOG_TAG,
			"Failed to write %s: %s",
			desc->key_name,
			esp_err_to_name(err)
		);
		return false;
	}

	err = nvs_commit(s_active_db->handle);
	if (err != ESP_OK) {
		ESP_LOGE(
			LOG_TAG,
			"Failed to commit %s: %s",
			desc->key_name,
			esp_err_to_name(err)
		);
		return false;
	}

	return true;
}

void configs_free(const void* data) {
	if (data != NULL)
		free((void*)data);
}
