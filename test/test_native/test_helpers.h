#ifndef ESP32_SCANNER_TEST_HELPERS_H
#define ESP32_SCANNER_TEST_HELPERS_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

inline std::vector<uint8_t> FromHex(const std::string& text) {
	std::vector<uint8_t> result;
	EXPECT_EQ(text.size() % 2, 0u);
	result.reserve(text.size() / 2);

	for (size_t index = 0; index < text.size(); index += 2) {
		unsigned value = 0;
		std::istringstream(text.substr(index, 2)) >> std::hex >> value;
		result.push_back(static_cast<uint8_t>(value));
	}

	return result;
}

inline std::string ToHex(const void* data, size_t size) {
	static constexpr char digits[] = "0123456789abcdef";
	const uint8_t* bytes = static_cast<const uint8_t*>(data);
	std::string result;
	result.reserve(size * 2);

	for (size_t index = 0; index < size; index++) {
		result.push_back(digits[bytes[index] >> 4]);
		result.push_back(digits[bytes[index] & 0x0F]);
	}

	return result;
}

inline std::string ToHex(const std::vector<uint8_t>& data) {
	return ToHex(data.data(), data.size());
}

template <size_t N>
inline std::string ToHex(const std::array<uint8_t, N>& data) {
	return ToHex(data.data(), data.size());
}

inline std::vector<uint8_t> Pattern(size_t size, uint8_t increment = 73, uint8_t start = 41) {
	std::vector<uint8_t> result(size);
	for (size_t index = 0; index < size; index++)
		result[index] = static_cast<uint8_t>(start + index * increment);
	return result;
}

template <size_t N>
inline uint16_t NetworkU16ToNativeHost(const uint8_t bytes[N]) {
	uint16_t value = 0;
	std::memcpy(&value, bytes, sizeof(value));
	return value;
}

template <typename T>
inline T* AsBytes(std::vector<uint8_t>& bytes) {
	return reinterpret_cast<T*>(bytes.data());
}

#endif
