// SPDX-License-Identifier: MIT
// Compile with -prealloc. One million keys cross the first uncached map rehash
// (~839k entries), the same boundary reached by large ownership AST scans.
module main

const key_count = 1_000_000
const sample_stride = 997

fn main() {
	mut seen := map[int]bool{}
	for key in 0 .. key_count {
		seen[key] = key % 3 != 0
	}
	assert seen.len == key_count
	for key in 0 .. key_count {
		assert key in seen
		assert seen[key] == (key % 3 != 0)
	}
	mut removed := 0
	for key := 0; key < key_count; key += sample_stride {
		seen.delete(key)
		removed++
	}
	assert seen.len == key_count - removed
	for key := 0; key < key_count; key += sample_stride {
		assert key !in seen
		seen[key] = key % 3 != 0
	}
	assert seen.len == key_count
	for key in 0 .. key_count {
		assert key in seen
		assert seen[key] == (key % 3 != 0)
	}
	println('Prealloc map growth regression passed (${key_count} keys).')
}
