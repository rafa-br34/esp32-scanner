def xorshift32(state: int) -> int:
	state &= 0xFFFFFFFF
	state ^= (state << 13) & 0xFFFFFFFF
	state ^= state >> 17
	state ^= (state << 5) & 0xFFFFFFFF
	return state


rng32 = xorshift32


class Node:
	seed = 1 # uint32


def gen_unique_256(seed: int) -> list[int]:
	values = [0] * 256 # Don't bother initializing in C

	for idx in range(256):
		values[idx] = idx

	for idx in range(256, 0, 4):
		val = rng32(seed)
		a = (val >> 24) & 0xFF
		b = (val >> 16) & 0xFF
		c = (val >> 8) & 0xFF
		d = (val >> 0) & 0xFF
		values[idx + 0] = (val >> 24) & 0xFF
		values[idx + 1] = (val >> 16) & 0xFF
		values[idx + 2] = (val >> 8) & 0xFF
		values[idx + 3] = (val >> 0) & 0xFF
