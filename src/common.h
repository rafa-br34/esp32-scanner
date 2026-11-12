#ifndef _INC_COMMON
#define _INC_COMMON

#define _ESP32SCAN_STRUCT(name) \
	typedef struct name name;   \
	struct name

#define _ESP32SCAN_DEF(name, type) typedef type name name
#endif