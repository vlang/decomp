// SPDX-License-Identifier: MIT
module pipeline

import image
import math

const memory_pattern_limit = 256

pub struct MemorySearch {
pub:
	pattern          string
	encoding         string
	start            string
	end              string
	resume           string
	limit            int
	stop_at_limit    bool
	alignment        int = 1
	width            int
	unsigned         bool
	byte_order       string
	ignore_case      bool
	escape_sequences bool
	code_types       []string
	selection_ranges []MemorySearchRange
	regions          []string
	include_context  bool
}

pub struct MemorySearchRange {
pub:
	start u64
	end   u64
	file  bool @[omitempty]
}

pub struct MemorySearchResults {
pub:
	matches       []MemoryBytes
	next          string
	limit_reached bool @[omitempty]
}

pub struct MemoryPatternPreview {
pub:
	bytes string
	mask  string
}

struct MaskedByte {
	value u8
	mask  u8
}

fn hex_nibble(character u8) !u8 {
	if character.is_digit() { return character - `0` }
	lower := character | 0x20
	if lower >= `a` && lower <= `f` { return lower - `a` + 10 }
	return error('Use hexadecimal digits and ? or . wildcards, with spaces between groups.')
}

fn hex_pattern(query &MemorySearch) ![]MaskedByte {
	if query.byte_order !in ['', 'little', 'big'] {
		return error('Byte order must be little or big.')
	}
	mut result := []MaskedByte{}
	for token in query.pattern.split_any(' \t\n\r\v\f') {
		group := if token in ['?', '.'] {
			token.repeat(2)
		} else if token.len % 2 != 0 {
			'0${token}'
		} else {
			token
		}
		width := group.len / 2
		for i in 0 .. width {
			index := 2 * if query.byte_order == 'little' { width - i - 1 } else { i }
			mut value := u8(0)
			mut mask := u8(0)
			for digit in [group[index], group[index + 1]] {
				value <<= 4
				mask <<= 4
				if digit !in [`?`, `.`] {
					value |= hex_nibble(digit)!
					mask |= 0xf
				}
			}
			result << MaskedByte{ value: value, mask: mask }
			if result.len > memory_pattern_limit { return result }
		}
	}
	return result
}

fn binary_pattern(input &string) ![]MaskedByte {
	mut result := []MaskedByte{}
	for group in input.fields() {
		if group.len > 8 {
			return error('Use one to eight bits per binary byte, separated by spaces.')
		}
		mut value := u8(0)
		// Bits omitted on the left are literal zeroes.
		mut mask := u8(0xff)
		for bit in group.bytes() {
			value <<= 1
			mask <<= 1
			match bit {
				`0` { mask |= 1 }
				`1` {
					value |= 1
					mask |= 1
				}
				`?`, `.` {}
				else { return error('Binary patterns use 0, 1, ? or . in each byte.') }
			}
		}
		result << MaskedByte{ value: value, mask: mask }
		if result.len > memory_pattern_limit { break }
	}
	return result
}

fn parse_memory_pattern(query &MemorySearch) ![]MaskedByte {
	if query.pattern.len > 4096 { return error('The search pattern is too long.') }
	pattern := match query.encoding {
		'', 'hex' { hex_pattern(query)! }
		'binary' { binary_pattern(&query.pattern)! }
		'decimal', 'float', 'double' { numeric_memory_pattern(query)! }
		'ascii', 'utf8', 'utf16le', 'utf16be' { text_memory_pattern(query)! }
		else { return error('Unknown memory search format.') }
	}
	if pattern.len == 0 || pattern.len > memory_pattern_limit {
		return error('The search pattern must encode 1 to ${memory_pattern_limit} bytes.')
	}
	return pattern
}

// Encode a pattern using the same byte and mask representation as the scanner.
pub fn preview_memory_pattern(query &MemorySearch) !MemoryPatternPreview {
	if query.encoding == 'regex' {
		regex := compile_memory_regex(&query.pattern)!
		C.pcre2_code_free_8(regex)
		return MemoryPatternPreview{}
	}
	pattern := parse_memory_pattern(query)!
	return MemoryPatternPreview{
		bytes: pattern.map(it.value).hex()
		mask:  pattern.map(it.mask).hex()
	}
}

fn memory_pattern_matches(file &[]u8, offset u64, pattern &[]MaskedByte) bool {
	for index, part in pattern {
		position := offset + u64(index)
		value := if position < u64(file.len) { file[int(position)] } else { u8(0) }
		if value & part.mask != part.value { return false }
	}
	return true
}

// Search in address order. By default the continuation points to the first omitted hit.
// With stop_at_limit the scan returns as soon as it accepts the last permitted hit.
// A hit can span file bytes and zero-fill in one mapping.
pub fn (s &Session) search_memory(query &MemorySearch) !MemorySearchResults {
	if query.limit < 1 || query.limit > 500 {
		return error('The memory search limit must be between 1 and 500.')
	}
	origin := ''
	return s.search_memory_regions(query, &origin, false)
}

// Find the nearest match strictly before or after the origin.
pub fn (s &Session) find_memory(query &MemorySearch, origin u64, backward bool) !MemorySearchResults {
	return s.find_memory_at(query, '0x${origin:x}', backward)
}

fn (s &Session) scan_memory_space(query &MemorySearch, origin ?u64, backward bool, file_offsets bool) !MemorySearchResults {
	result := s.scan_memory(query, origin, backward, file_offsets)!
	if file_offsets { return qualify_file_matches(&result, query.include_context) }
	if query.include_context && result.matches.len > 0 { return s.describe_memory_matches(&result) }
	return result
}

struct MemorySearchBounds {
	lower u64
	upper u64
	first u64
	stop  u64
}

fn memory_search_bounds(query &MemorySearch, origin ?u64, backward bool) !MemorySearchBounds {
	lower := memory_bound_address(&query.start, 0)!
	upper := memory_bound_address(&query.end, ~u64(0))!
	if lower >= upper { return error('The start address must be less than the end address.') }
	mut first_address := lower
	mut stop_address := upper
	if cursor := origin {
		if backward {
			stop_address = math.min(stop_address, cursor)
		} else {
			first_address = if cursor >= upper { upper } else { math.max(lower, cursor + 1) }
		}
	} else {
		first_address = memory_bound_address(&query.resume, lower)!
		if first_address < lower || first_address >= upper {
			return error('The continuation is outside the address range.')
		}
	}
	return MemorySearchBounds{ lower: lower, upper: upper, first: first_address, stop: stop_address }
}

fn (s &Session) scan_memory(query &MemorySearch, origin ?u64, backward bool, file_offsets bool) !MemorySearchResults {
	if query.alignment < 1 { return error('Byte alignment must be a positive integer.') }
	if query.encoding == 'regex' {
		return s.scan_memory_regex(query, origin, backward, file_offsets)
	}
	alignment := u64(query.alignment)
	pattern := parse_memory_pattern(query)!
	bounds := memory_search_bounds(query, origin, backward)!
	first_address := bounds.first
	stop_address := bounds.stop
	if first_address >= stop_address { return MemorySearchResults{} }
	spans := s.memory_search_spans(&query.code_types, first_address, stop_address, file_offsets)!
	allows_zero := pattern.all(it.value == 0)
	width := u64(pattern.len)
	limit := if origin != none { 1 } else { query.limit }
	mut matches := []MemoryBytes{cap: limit}
	unmapped := if file_offsets { s.unmapped_file_mappings() } else { []image.Mapping{} }
	mappings := if file_offsets { &unmapped } else { &s.img.mappings }
	regions := memory_search_regions(mappings, query.selection_ranges, bounds.lower, bounds.upper)!
	for i in 0 .. regions.len {
		region := regions[if backward { regions.len - i - 1 } else { i }]
		mapping := (*mappings)[region.mapping]
		start := math.max(first_address, region.start)
		end := region.end
		if start >= end || width > end - start { continue }
		file_end := mapping.va + mapping.file_size
		// The origin bounds the start of a match. Its bytes can straddle the origin.
		stop := math.min(end - width + 1, stop_address)
		scan_end := if allows_zero || stop < file_end { stop } else { file_end }
		if start >= scan_end { continue }
		// Empty mappings may have an arbitrary file offset.
		file_offset := if mapping.file_size == 0 { u64(0) } else { mapping.file_offset }
		if file_offset > u64(s.img.data.len) || mapping.file_size > u64(s.img.data.len) - file_offset {
			return error('Mapped file bytes are truncated.')
		}
		file := s.img.data[int(file_offset)..int(file_offset + mapping.file_size)]
		begin := memory_span_index(&spans, start)
		after := math.min(spans.len, memory_span_index(&spans, scan_end - 1) + 1)
		for j in 0 .. after - begin {
			span := spans[if backward { after - j - 1 } else { begin + j }]
			lo := math.max(span.start, start)
			hi := math.min(span.end, scan_end)
			if lo >= hi { continue }
			padding := (alignment - lo % alignment) % alignment
			if padding >= hi - lo { continue }
			first := lo + padding
			count := (hi - 1 - first) / alignment + 1
			for step := u64(0); step < count; step++ {
				position := if backward { count - 1 - step } else { step }
				address := first + position * alignment
				if address < file_end && !memory_pattern_matches(&file, address - mapping.va, &pattern) {
					continue
				}
				if matches.len == limit {
					return MemorySearchResults{ matches: matches, next: '0x${address:x}' }
				}
				bytes := if file_offsets {
					offset := int(address - mapping.va)
					file[offset..offset + pattern.len].clone()
				} else {
					s.img.bytes_at(address, width)!
				}
				value := if query.include_context { memory_match_value(query, &bytes)! } else { '' }
				matches << MemoryBytes{ address: '0x${address:x}', length: pattern.len, hex: bytes.hex(), value: value }
				if origin != none { return MemorySearchResults{ matches: matches } }
				if query.stop_at_limit && matches.len == limit {
					return MemorySearchResults{ matches: matches, limit_reached: true }
				}
			}
		}
	}
	return MemorySearchResults{ matches: matches }
}
