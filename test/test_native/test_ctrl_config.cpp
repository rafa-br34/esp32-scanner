#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "mocks/nvs_mock.h"

extern "C" {
#include "ctrl-config.h"
}

namespace {

using ::testing::_;
using ::testing::Return;
using ::testing::StrEq;

class ConfigTest : public ::testing::Test {
protected:
	struct FakeNvs {
		std::map<std::string, std::map<std::string, std::string>> namespaces;
		std::map<nvs_handle_t, std::string> open_handles;
		std::vector<nvs_handle_t> opened_handles;
		nvs_handle_t next_handle = 1;
	};

	MockNvs& mock = NvsMock();
	FakeNvs nvs;

	void SetUp() override {
		::testing::Mock::VerifyAndClearExpectations(&mock);
		nvs = FakeNvs{};

		ON_CALL(mock, Open(_, _, _)).WillByDefault([this](const char* name, nvs_open_mode_t, nvs_handle_t* out) {
			const nvs_handle_t handle = nvs.next_handle++;
			nvs.open_handles[handle] = name;
			nvs.opened_handles.push_back(handle);
			*out = handle;
			return ESP_OK;
		});
		ON_CALL(mock, Close(_)).WillByDefault([this](nvs_handle_t handle) {
			nvs.open_handles.erase(handle);
		});
		ON_CALL(mock, GetStr(_, _, _, _)).WillByDefault(
			[this](nvs_handle_t handle, const char* key, char* value, size_t* length) {
				const auto handle_it = nvs.open_handles.find(handle);
				if (handle_it == nvs.open_handles.end())
					return ESP_ERR_NVS_INVALID_HANDLE;
				const auto namespace_it = nvs.namespaces.find(handle_it->second);
				if (namespace_it == nvs.namespaces.end())
					return ESP_ERR_NVS_NOT_FOUND;
				const auto value_it = namespace_it->second.find(key);
				if (value_it == namespace_it->second.end())
					return ESP_ERR_NVS_NOT_FOUND;
				const size_t required = value_it->second.size() + 1;
				if (value == nullptr) {
					*length = required;
					return ESP_OK;
				}
				if (*length < required) {
					*length = required;
					return ESP_ERR_NVS_INVALID_LENGTH;
				}
				std::memcpy(value, value_it->second.c_str(), required);
				*length = required;
				return ESP_OK;
			}
		);
		ON_CALL(mock, SetStr(_, _, _)).WillByDefault(
			[this](nvs_handle_t handle, const char* key, const char* value) {
				const auto handle_it = nvs.open_handles.find(handle);
				if (handle_it == nvs.open_handles.end())
					return ESP_ERR_NVS_INVALID_HANDLE;
				nvs.namespaces[handle_it->second][key] = value;
				return ESP_OK;
			}
		);
		ON_CALL(mock, Commit(_)).WillByDefault(Return(ESP_OK));
		ON_CALL(mock, EraseKey(_, _)).WillByDefault([this](nvs_handle_t handle, const char* key) {
			const auto handle_it = nvs.open_handles.find(handle);
			if (handle_it == nvs.open_handles.end())
				return ESP_ERR_NVS_INVALID_HANDLE;
			auto& values = nvs.namespaces[handle_it->second];
			const auto value_it = values.find(key);
			if (value_it == values.end())
				return ESP_ERR_NVS_NOT_FOUND;
			values.erase(value_it);
			return ESP_OK;
		});
	}

	void TearDown() override {
		::testing::Mock::VerifyAndClearExpectations(&mock);
	}

};

constexpr const char* kLegacyKey = "comms_key_curr";

TEST_F(ConfigTest, OpenCloseAndStatus) {
	EXPECT_CALL(mock, Open(StrEq("espscan"), NVS_READWRITE, _)).Times(1);
	EXPECT_CALL(mock, Close(_)).Times(1);

	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ASSERT_NE(db, nullptr);
	EXPECT_EQ(configs_db_status(db), CFG_DB_STATUS_OPEN);
	EXPECT_EQ(nvs.open_handles.size(), 1u);
	EXPECT_NE(nvs.open_handles.begin()->second.find("espscan"), std::string::npos);

	configs_db_close(db);
	EXPECT_TRUE(nvs.open_handles.empty());
	EXPECT_EQ(configs_db_status(nullptr), CFG_DB_STATUS_CLOSED);
	configs_db_close(nullptr);
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_COMMS_HOST_ADDR), nullptr);
}

TEST_F(ConfigTest, InvalidDatabaseSelectionIsRejected) {
	EXPECT_CALL(mock, Open(_, _, _)).Times(0);
	EXPECT_EQ(configs_db_open(CFG_DB_LIST_COUNT), nullptr);
	EXPECT_EQ(configs_db_open(static_cast<cfg_db_list_t>(-1)), nullptr);
}

TEST_F(ConfigTest, OpenFailureProducesAnErrorHandle) {
	ON_CALL(mock, Open(_, _, _)).WillByDefault(Return(ESP_ERR_NVS_NO_FREE_PAGES));
	EXPECT_CALL(mock, Close(_)).Times(0);

	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ASSERT_NE(db, nullptr);
	EXPECT_EQ(configs_db_status(db), CFG_DB_STATUS_ERROR);
	EXPECT_TRUE(nvs.open_handles.empty());
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_HOST_WIFI_SSID, "ssid"));
	configs_db_close(db);
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);
}

TEST_F(ConfigTest, OpeningAnotherDatabaseClosesThePreviousOne) {
	EXPECT_CALL(mock, Open(StrEq("espscan"), NVS_READWRITE, _)).Times(1);
	EXPECT_CALL(mock, Open(StrEq("espscan-bak"), NVS_READWRITE, _)).Times(1);
	EXPECT_CALL(mock, Close(_)).Times(2);

	cfg_db_t* first = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ASSERT_NE(first, nullptr);
	const nvs_handle_t first_handle = nvs.opened_handles.back();
	cfg_db_t* second = configs_db_open(CFG_DB_LIST_ESPSCAN_BAK);
	ASSERT_NE(second, nullptr);
	EXPECT_EQ(nvs.open_handles.count(first_handle), 0u);
	EXPECT_EQ(nvs.open_handles.size(), 1u);
	configs_db_close(second);
}

TEST_F(ConfigTest, DescriptorsExposeNamesAndStringLimits) {
	struct Expected {
		cfg_kv_list_t key;
		const char* name;
		size_t min_size;
		size_t max_size;
	};
	const Expected keys[] = {
		{CFG_KV_LIST_HOST_WIFI_SSID, "host_wifi_ssid", 0, 32},
		{CFG_KV_LIST_HOST_WIFI_PASS, "host_wifi_pass", 0, 64},
		{CFG_KV_LIST_COMMS_HOST_ADDR, "comms_host_addr", 1, 64},
		{CFG_KV_LIST_COMMS_HOST_PORT, "comms_host_port", 1, 5},
		{CFG_KV_LIST_COMMS_HOST_KEY, "comms_host_key", 64, 64},
	};

	for (const Expected& expected : keys) {
		EXPECT_STREQ(configs_kv_name(expected.key), expected.name);
		size_t min_size = 0;
		size_t max_size = 0;
		EXPECT_TRUE(configs_str_limits(expected.key, &min_size, &max_size));
		EXPECT_EQ(min_size, expected.min_size);
		EXPECT_EQ(max_size, expected.max_size);
		EXPECT_TRUE(configs_str_limits(expected.key, nullptr, nullptr));
	}

	EXPECT_EQ(configs_kv_name(static_cast<cfg_kv_list_t>(__CFG_KV_LIST_COUNT)), nullptr);
	EXPECT_EQ(configs_kv_name(static_cast<cfg_kv_list_t>(-1)), nullptr);
	EXPECT_FALSE(configs_str_limits(static_cast<cfg_kv_list_t>(__CFG_KV_LIST_COUNT), nullptr, nullptr));
}

TEST_F(ConfigTest, StringValidationEnforcesEachKeysBounds) {
	struct Expected {
		cfg_kv_list_t key;
		size_t min_size;
		size_t max_size;
	};
	const Expected keys[] = {
		{CFG_KV_LIST_HOST_WIFI_SSID, 0, 32},
		{CFG_KV_LIST_HOST_WIFI_PASS, 0, 64},
		{CFG_KV_LIST_COMMS_HOST_ADDR, 1, 64},
		{CFG_KV_LIST_COMMS_HOST_PORT, 1, 5},
		{CFG_KV_LIST_COMMS_HOST_KEY, 64, 64},
	};
	for (const Expected& expected : keys) {
		EXPECT_TRUE(configs_str_validate(expected.key, std::string(expected.min_size, 'x').c_str()));
		EXPECT_TRUE(configs_str_validate(expected.key, std::string(expected.max_size, 'x').c_str()));
		EXPECT_FALSE(configs_str_validate(expected.key, std::string(expected.max_size + 1, 'x').c_str()));
		if (expected.min_size > 0)
			EXPECT_FALSE(configs_str_validate(expected.key, std::string(expected.min_size - 1, 'x').c_str()));
		EXPECT_FALSE(configs_str_validate(expected.key, nullptr));
	}
	EXPECT_FALSE(configs_str_validate(static_cast<cfg_kv_list_t>(__CFG_KV_LIST_COUNT), "x"));
}

TEST_F(ConfigTest, SetAndGetRoundTripEveryString) {
	const size_t lengths[] = {5, 10, 3, 4, 64};
	ASSERT_EQ(sizeof(lengths) / sizeof(lengths[0]), __CFG_KV_LIST_COUNT);
	for (size_t index = 0; index < __CFG_KV_LIST_COUNT; index++)
		nvs.namespaces["espscan"][configs_kv_name(static_cast<cfg_kv_list_t>(index))] =
			std::string(lengths[index], static_cast<char>('a' + index));

	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ASSERT_EQ(configs_db_status(db), CFG_DB_STATUS_OPEN);
	for (size_t index = 0; index < __CFG_KV_LIST_COUNT; index++) {
		const cfg_kv_list_t key = static_cast<cfg_kv_list_t>(index);
		const std::string expected(lengths[index], static_cast<char>('a' + index));
		char* value = configs_str_get(key);
		ASSERT_NE(value, nullptr) << index;
		EXPECT_STREQ(value, expected.c_str());
		configs_free(value);
	}
	configs_free(nullptr);
	configs_db_close(db);
}

TEST_F(ConfigTest, ReadsEmptyAllowedStrings) {
	nvs.namespaces["espscan"]["host_wifi_ssid"] = "";
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	char* value = configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID);
	ASSERT_NE(value, nullptr);
	EXPECT_STREQ(value, "");
	configs_free(value);
	configs_db_close(db);
}

TEST_F(ConfigTest, SetWritesAndCommitsTheValue) {
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ASSERT_EQ(configs_db_status(db), CFG_DB_STATUS_OPEN);
	EXPECT_CALL(mock, SetStr(_, StrEq("comms_host_addr"), StrEq("10.1.2.3"))).Times(1);
	EXPECT_CALL(mock, Commit(_)).Times(1);
	EXPECT_TRUE(configs_str_set(CFG_KV_LIST_COMMS_HOST_ADDR, "10.1.2.3"));
	EXPECT_EQ(nvs.namespaces["espscan"]["comms_host_addr"], "10.1.2.3");
	configs_db_close(db);
}

TEST_F(ConfigTest, SetRejectsInvalidArgumentsBeforeTouchingNvs) {
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_HOST_WIFI_SSID, "no-db"));
	EXPECT_CALL(mock, SetStr(_, _, _)).Times(0);
	EXPECT_CALL(mock, Commit(_)).Times(0);

	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	EXPECT_FALSE(configs_str_set(static_cast<cfg_kv_list_t>(__CFG_KV_LIST_COUNT), "x"));
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_HOST_WIFI_SSID, nullptr));
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_HOST_WIFI_SSID, std::string(33, 'x').c_str()));
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_COMMS_HOST_ADDR, ""));
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_COMMS_HOST_PORT, std::string(6, '1').c_str()));
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_COMMS_HOST_KEY, std::string(63, 'a').c_str()));
	configs_db_close(db);
}

TEST_F(ConfigTest, SetReportsNvsWriteFailure) {
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ON_CALL(mock, SetStr(_, _, _)).WillByDefault(Return(ESP_ERR_NVS_NO_FREE_PAGES));
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_HOST_WIFI_SSID, "ssid"));
	configs_db_close(db);
}

TEST_F(ConfigTest, SetReportsNvsCommitFailure) {
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ON_CALL(mock, Commit(_)).WillByDefault(Return(ESP_FAIL));
	EXPECT_FALSE(configs_str_set(CFG_KV_LIST_HOST_WIFI_SSID, "ssid"));
	configs_db_close(db);
}

TEST_F(ConfigTest, GetRejectsInvalidAndMissingValues) {
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);
	EXPECT_EQ(configs_str_get(static_cast<cfg_kv_list_t>(__CFG_KV_LIST_COUNT)), nullptr);

	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);
	configs_db_close(db);
}

TEST_F(ConfigTest, GetReportsNvsReadErrorsAndInvalidLengths) {
	nvs.namespaces["espscan"]["host_wifi_ssid"] = std::string(33, 'x');
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);

	/* Stored value is longer than this key's 32-byte limit. */
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);

	/* A zero length from NVS is invalid because it cannot include the NUL. */
	ON_CALL(mock, GetStr(_, _, _, _)).WillByDefault(
		[](nvs_handle_t, const char*, char*, size_t* length) {
			*length = 0;
			return ESP_OK;
		}
	);
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);

	/* The second NVS read (into the allocated buffer) can fail too. */
	int calls = 0;
	ON_CALL(mock, GetStr(_, _, _, _)).WillByDefault(
		[&calls](nvs_handle_t, const char*, char* value, size_t* length) {
			calls++;
			if (value == nullptr) {
				*length = 4;
				return ESP_OK;
			}
			return ESP_FAIL;
		}
	);
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);
	EXPECT_EQ(calls, 2);

	/* A different NVS error is reported as a missing value. */
	ON_CALL(mock, GetStr(_, _, _, _)).WillByDefault(Return(ESP_ERR_NVS_INVALID_HANDLE));
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);
	configs_db_close(db);
}

TEST_F(ConfigTest, MigratesLegacyCommsKey) {
	const std::string key(64, 'a');
	nvs.namespaces["espscan"][kLegacyKey] = key;
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);

	char* value = configs_str_get(CFG_KV_LIST_COMMS_HOST_KEY);
	ASSERT_NE(value, nullptr);
	EXPECT_STREQ(value, key.c_str());
	configs_free(value);
	EXPECT_EQ(nvs.namespaces["espscan"]["comms_host_key"], key);
	EXPECT_EQ(nvs.namespaces["espscan"].count(kLegacyKey), 0u);
	configs_db_close(db);
}

TEST_F(ConfigTest, MigrationCommitFailureStillReturnsLegacyValue) {
	const std::string key(64, 'b');
	nvs.namespaces["espscan"][kLegacyKey] = key;
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ON_CALL(mock, Commit(_)).WillByDefault(Return(ESP_FAIL));

	char* value = configs_str_get(CFG_KV_LIST_COMMS_HOST_KEY);
	ASSERT_NE(value, nullptr);
	EXPECT_STREQ(value, key.c_str());
	configs_free(value);
	EXPECT_EQ(nvs.namespaces["espscan"]["comms_host_key"], key);
	EXPECT_EQ(nvs.namespaces["espscan"][kLegacyKey], key);
	configs_db_close(db);
}

TEST_F(ConfigTest, MigrationEraseFailureKeepsCanonicalCopy) {
	const std::string key(64, 'c');
	nvs.namespaces["espscan"][kLegacyKey] = key;
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ON_CALL(mock, EraseKey(_, _)).WillByDefault(Return(ESP_ERR_NVS_REMOVE_FAILED));

	char* value = configs_str_get(CFG_KV_LIST_COMMS_HOST_KEY);
	ASSERT_NE(value, nullptr);
	EXPECT_STREQ(value, key.c_str());
	configs_free(value);
	EXPECT_EQ(nvs.namespaces["espscan"]["comms_host_key"], key);
	EXPECT_EQ(nvs.namespaces["espscan"][kLegacyKey], key);
	configs_db_close(db);
}

TEST_F(ConfigTest, MigrationWriteFailureStillReturnsLegacyValue) {
	const std::string key(64, 'd');
	nvs.namespaces["espscan"][kLegacyKey] = key;
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	ON_CALL(mock, SetStr(_, _, _)).WillByDefault(Return(ESP_FAIL));

	char* value = configs_str_get(CFG_KV_LIST_COMMS_HOST_KEY);
	ASSERT_NE(value, nullptr);
	EXPECT_STREQ(value, key.c_str());
	configs_free(value);
	EXPECT_EQ(nvs.namespaces["espscan"].count("comms_host_key"), 0u);
	EXPECT_EQ(nvs.namespaces["espscan"][kLegacyKey], key);
	configs_db_close(db);
}

TEST_F(ConfigTest, MissingOrMalformedLegacyValueReturnsNull) {
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_COMMS_HOST_KEY), nullptr);

	nvs.namespaces["espscan"][kLegacyKey] = std::string(65, 'e');
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_COMMS_HOST_KEY), nullptr);
	configs_db_close(db);
}

TEST_F(ConfigTest, LegacyFallbackOnlyAppliesToTheCommsKey) {
	nvs.namespaces["espscan"][kLegacyKey] = std::string(64, 'f');
	cfg_db_t* db = configs_db_open(CFG_DB_LIST_ESPSCAN);
	EXPECT_EQ(configs_str_get(CFG_KV_LIST_HOST_WIFI_SSID), nullptr);
	EXPECT_EQ(nvs.namespaces["espscan"][kLegacyKey], std::string(64, 'f'));
	configs_db_close(db);
}

}  // namespace
