#ifndef _INC_ESP32_SCANNER_COMMON
#define _INC_ESP32_SCANNER_COMMON

#define _ESP32SCAN_STRUCT(name) \
	typedef struct name name;   \
	struct name

#define _ESP32SCAN_DEF(name, type) typedef type name name

#ifndef BIT
	#define BIT(x) (1UL << (x))
#endif

#endif