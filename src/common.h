#ifndef _INC_ESP32_SCANNER_COMMON
#define _INC_ESP32_SCANNER_COMMON

#define _ESP32SCAN_STRUCT(name) \
	typedef struct name name;   \
	struct name

#define _ESP32SCAN_DEF(name, type) typedef type name name

#define SHORT_FILE          (strrchr(__FILE__, '/') ? strrchr(__FILE__, '/') + 1 : __FILE__)
#define STRINGIFY_HELPER(x) #x
#define STRINGIFY(x)        STRINGIFY_HELPER(x)
#define LOG_TAG             "esp32scan/" __FILE_NAME__ ":" STRINGIFY(__LINE__)
#define LOG_TAG_NAME(name)  "esp32scan/" __FILE_NAME__ ":" STRINGIFY(__LINE__) " <" name ">"

#ifndef BIT
	#define BIT(x) (1UL << (x))
#endif

#endif