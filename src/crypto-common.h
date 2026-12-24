#ifndef _INC_ESP32_SCANNER_CRYPTO_COMMON
#define _INC_ESP32_SCANNER_CRYPTO_COMMON

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
	#define CRYPTO_ALWAYS_INLINE inline __attribute__((always_inline))
#else
	#define CRYPTO_ALWAYS_INLINE inline
#endif

#define CRYPTO_ROTL32(x, n) (((x) << ((n) & 31)) | ((x) >> ((32 - ((n) & 31)) & 31)))
#define CRYPTO_ROTR32(x, n) (((x) >> ((n) & 31)) | ((x) << ((32 - ((n) & 31)) & 31)))
#define CRYPTO_ALIGNED(ptr) (((uintptr_t)(ptr) & 3u) == 0u)

static CRYPTO_ALWAYS_INLINE uint32_t crypto_rotl32(uint32_t x, uint8_t n) { return (x << n) | (x >> (32 - n)); }
static CRYPTO_ALWAYS_INLINE uint32_t crypto_rotr32(uint32_t x, uint8_t n) { return (x >> n) | (x << (32 - n)); }

typedef uint8_t __attribute__((may_alias)) crypto_u8_alias;
typedef uint16_t __attribute__((may_alias)) crypto_u16_alias;
typedef uint32_t __attribute__((may_alias)) crypto_u32_alias;
typedef uint64_t __attribute__((may_alias)) crypto_u64_alias;


static inline void crypto_zero(void* ptr, size_t size) {
	volatile uint8_t* u8_ptr = (volatile uint8_t*)ptr;

	while (size > 0) {
		*u8_ptr++ = 0;
		size--;
	}
}
#define crypto_zero_sizeof(value) crypto_zero((value), sizeof((value)))

static CRYPTO_ALWAYS_INLINE void crypto_fastzero(void* ptr, size_t size) {
	memset(ptr, 0, size); // NOLINT(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
}
#define crypto_fastzero_sizeof(value) crypto_fastzero((value), sizeof((value)))

// Constant time comparison
static CRYPTO_ALWAYS_INLINE bool crypto_compare(const void* a_ptr, const void* b_ptr, size_t size) {
	uint32_t difference = 0;

	for (size_t i = 0; i < size; i++)
		difference |= (uint32_t)(((uint8_t*)a_ptr)[i] ^ ((uint8_t*)b_ptr)[i]);

	return difference == 0;
}

//
// Little-endian
//

//
// rd32le
static CRYPTO_ALWAYS_INLINE uint32_t crypto_rd32le(const uint8_t* ptr) {
	return (uint32_t)ptr[0] | ((uint32_t)ptr[1] << 8) | ((uint32_t)ptr[2] << 16) | ((uint32_t)ptr[3] << 24);
}
static CRYPTO_ALWAYS_INLINE uint32_t crypto_rd32le_aligned(const uint8_t* ptr) {
	uint32_t value = *(const crypto_u32_alias*)__builtin_assume_aligned(ptr, 4);

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	value = __builtin_bswap32(value);
#endif
	return value;
}
static CRYPTO_ALWAYS_INLINE uint32_t crypto_rd32le_optalign(const uint8_t* ptr, const uint_fast8_t aligned) {
	return aligned ? crypto_rd32le_aligned(ptr) : crypto_rd32le(ptr);
}
//
// wr32le
static CRYPTO_ALWAYS_INLINE void crypto_wr32le(uint8_t* ptr, uint32_t val) {
	ptr[0] = (uint8_t)val;
	ptr[1] = (uint8_t)(val >> 8);
	ptr[2] = (uint8_t)(val >> 16);
	ptr[3] = (uint8_t)(val >> 24);
}


//
// rd64le
static CRYPTO_ALWAYS_INLINE uint64_t crypto_rd64le(const uint8_t* ptr) {
	return (uint64_t)crypto_rd32le(ptr + 0) | ((uint64_t)crypto_rd32le(ptr + 4) << 32);
}
static CRYPTO_ALWAYS_INLINE uint64_t crypto_rd64le_aligned(const uint8_t* ptr) {
	uint64_t value = *(const crypto_u64_alias*)__builtin_assume_aligned(ptr, 8);

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	value = __builtin_bswap64(value);
#endif
	return value;
}
static CRYPTO_ALWAYS_INLINE uint64_t crypto_rd64le_optalign(const uint8_t* ptr, const uint_fast8_t aligned) {
	return aligned ? crypto_rd64le_aligned(ptr) : crypto_rd64le(ptr);
}
//
// wr64le
static CRYPTO_ALWAYS_INLINE void crypto_wr64le(uint8_t* ptr, uint64_t val) {
	crypto_wr32le(ptr + 0, (uint32_t)val);
	crypto_wr32le(ptr + 4, (uint32_t)(val >> 32));
}


//
// Big-endian
//

//
//
// rd16be
static CRYPTO_ALWAYS_INLINE uint16_t crypto_rd16be(const uint8_t* ptr) {
	return (uint16_t)(((uint16_t)ptr[0] << 8) | (uint16_t)ptr[1]);
}
//
// rd32be
static CRYPTO_ALWAYS_INLINE uint32_t crypto_rd32be(const uint8_t* ptr) {
	return ((uint32_t)ptr[0] << 24) | ((uint32_t)ptr[1] << 16) | ((uint32_t)ptr[2] << 8) | (uint32_t)ptr[3];
}
static CRYPTO_ALWAYS_INLINE uint32_t crypto_rd32be_aligned(const uint8_t* ptr) {
	uint32_t value = *(const crypto_u32_alias*)__builtin_assume_aligned(ptr, 4);

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	value = __builtin_bswap32(value);
#endif
	return value;
}
static CRYPTO_ALWAYS_INLINE uint32_t crypto_rd32be_optalign(const uint8_t* ptr, const uint_fast8_t aligned) {
	return aligned ? crypto_rd32be_aligned(ptr) : crypto_rd32be(ptr);
}
//
// wr32be
static CRYPTO_ALWAYS_INLINE void crypto_wr32be(uint8_t* ptr, uint32_t val) {
	ptr[0] = (uint8_t)(val >> 24);
	ptr[1] = (uint8_t)(val >> 16);
	ptr[2] = (uint8_t)(val >> 8);
	ptr[3] = (uint8_t)val;
}


//
// rd64be
static CRYPTO_ALWAYS_INLINE uint64_t crypto_rd64be(const uint8_t* ptr) {
	return ((uint64_t)crypto_rd32be(ptr + 0) << 32) | (uint64_t)crypto_rd32be(ptr + 4);
}
static CRYPTO_ALWAYS_INLINE uint64_t crypto_rd64be_aligned(const uint8_t* ptr) {
	uint64_t value = *(const crypto_u64_alias*)__builtin_assume_aligned(ptr, 8);

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	value = __builtin_bswap64(value);
#endif
	return value;
}
static CRYPTO_ALWAYS_INLINE uint64_t crypto_rd64be_optalign(const uint8_t* ptr, const uint_fast8_t aligned) {
	return aligned ? crypto_rd64be_aligned(ptr) : crypto_rd64be(ptr);
}
//
// wr64be
static CRYPTO_ALWAYS_INLINE void crypto_wr64be(uint8_t* ptr, uint64_t val) {
	crypto_wr32be(ptr + 0, (uint32_t)(val >> 32));
	crypto_wr32be(ptr + 4, (uint32_t)val);
}

#endif
