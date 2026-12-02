// SPDX-License-Identifier: MIT
// Standalone runtime gate for the pinned V map rehash patch. Compile with
// -prealloc and run explicitly; this is not an application ownership test.
module main

fn expected_value(key int) i64 {
	return i64(key) * 7919 - 17
}

fn verify_entries(entries &map[int]i64, count int) {
	assert entries.len == count
	for key in 0 .. count {
		value := entries[key] or { panic('map lost key ${key} of ${count}') }
		assert value == expected_value(key), 'wrong value for key ${key}'
	}
	mut visited := 0
	for key, value in entries {
		assert key >= 0 && key < count
		assert value == expected_value(key)
		visited++
	}
	assert visited == count
}

fn main() {
	// Reserving a large metadata table after population used to call the
	// preallocation allocator's size-less realloc and overread the old table.
	mut reserved := map[int]i64{}
	for key in 0 .. 257 { reserved[key] = expected_value(key) }
	verify_entries(&reserved, 257)
	reserved.reserve(1_000_000)
	verify_entries(&reserved, 257)
	for key in 257 .. 16384 { reserved[key] = expected_value(key) }
	verify_entries(&reserved, 16384)
	reserved.reserve(1_000_000)
	verify_entries(&reserved, 16384)

	// Ordinary insertions exercise successive cached rehashes independently of
	// reserve, checking every previous entry after each growth stage.
	mut grown := map[int]i64{}
	mut previous := 0
	for count in [32, 256, 2048, 16384] {
		for key in previous .. count { grown[key] = expected_value(key) }
		verify_entries(&grown, count)
		previous = count
	}
	println('PASS populated map reserve and incremental rehash preserve every entry')
}
