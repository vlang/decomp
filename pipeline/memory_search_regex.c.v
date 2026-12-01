// SPDX-License-Identifier: MIT
module pipeline

import image
import math
import strings

#pkgconfig libpcre2-8
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

fn C.pcre2_compile_8(&u8, uint, u32, &int, &uint, voidptr) voidptr
fn C.pcre2_code_free_8(voidptr)
fn C.pcre2_get_error_message_8(int, &u8, uint) int
fn C.pcre2_match_data_create_from_pattern_8(voidptr, voidptr) voidptr
fn C.pcre2_match_data_free_8(voidptr)
fn C.pcre2_match_context_create_8(voidptr) voidptr
fn C.pcre2_match_context_free_8(voidptr)
fn C.pcre2_set_offset_limit_8(voidptr, uint) int
fn C.pcre2_match_8(voidptr, &u8, uint, uint, u32, voidptr, voidptr) int
fn C.pcre2_get_ovector_pointer_8(voidptr) &uint

const memory_regex_preview_size = 256

fn memory_regex_error(code int) string {
	mut buffer := [256]u8{}
	length := C.pcre2_get_error_message_8(code, &buffer[0], uint(buffer.len))
	if length < 0 { return 'error ${code}' }
	return unsafe { tos(&buffer[0], length).clone() }
}

fn compile_memory_regex(pattern &string) !voidptr {
	if pattern.len == 0 { return error('Enter a regular expression.') }
	if pattern.len > 4096 { return error('The search pattern is too long.') }
	mut code := 0
	mut offset := uint(0)
	regex := C.pcre2_compile_8(pattern.str, uint(pattern.len),
		u32(C.PCRE2_DOTALL | C.PCRE2_NEVER_UTF | C.PCRE2_USE_OFFSET_LIMIT), &code, &offset, unsafe { nil })
	if regex == unsafe { nil } {
		return error('Regular expression error at byte ${offset}: ${memory_regex_error(code)}.')
	}
	return regex
}

struct MemoryRegexMatch {
	start int
	end   int
}

struct MemoryRegex {
	code    voidptr
	data    voidptr
	context voidptr
}

fn (regex &MemoryRegex) next(subject &[]u8, offset int) !MemoryRegexMatch {
	status := C.pcre2_match_8(regex.code, subject.data, uint(subject.len), uint(offset),
		u32(C.PCRE2_NOTEMPTY), regex.data, regex.context)
	if status == C.PCRE2_ERROR_NOMATCH { return MemoryRegexMatch{} }
	if status < 0 {
		return error('Regular expression search failed: ${memory_regex_error(status)}.')
	}
	vector := C.pcre2_get_ovector_pointer_8(regex.data)
	return unsafe { MemoryRegexMatch{ start: int(vector[0]), end: int(vector[1]) } }
}

fn memory_regex_bytes(subject &[]u8, hit MemoryRegexMatch, base u64, include_context bool) MemoryBytes {
	last := hit.start + math.min(hit.end - hit.start, memory_regex_preview_size)
	bytes := (*subject)[hit.start..last]
	value := if include_context { memory_regex_value(&bytes, last < hit.end) } else { '' }
	return MemoryBytes{
		address: '0x${base + u64(hit.start):x}'
		length:  hit.end - hit.start
		hex:     bytes.hex()
		value:   value
	}
}

fn memory_regex_value(bytes &[]u8, clipped bool) string {
	mut value := strings.new_builder(bytes.len)
	for byte in *bytes {
		if byte >= 0x80 {
			value.write_string('\\x${byte:02x}')
		} else {
			value.write_string(display_memory_text(byte.ascii_str()))
		}
	}
	if clipped { value.write_string('…') }
	return value.str()
}

fn (s &Session) scan_memory_regex(query &MemorySearch, origin ?u64, backward bool, file_offsets bool) !MemorySearchResults {
	code := compile_memory_regex(&query.pattern)!
	defer { C.pcre2_code_free_8(code) }
	bounds := memory_search_bounds(query, origin, backward)!
	if bounds.first >= bounds.stop { return MemorySearchResults{} }
	spans := s.memory_search_spans(&query.code_types, bounds.first, bounds.stop, file_offsets)!
	if spans.len == 0 { return MemorySearchResults{} }
	unmapped := if file_offsets { s.unmapped_file_mappings() } else { []image.Mapping{} }
	mappings := if file_offsets { &unmapped } else { &s.img.mappings }
	regions := memory_search_regions(mappings, query.selection_ranges, bounds.lower, bounds.upper)!
	data := C.pcre2_match_data_create_from_pattern_8(code, unsafe { nil })
	if data == unsafe { nil } { return error('Could not allocate regular expression match data.') }
	defer { C.pcre2_match_data_free_8(data) }
	context := C.pcre2_match_context_create_8(unsafe { nil })
	if context == unsafe { nil } { return error('Could not allocate regular expression context.') }
	defer { C.pcre2_match_context_free_8(context) }
	regex := MemoryRegex{ code: code, data: data, context: context }
	mut matches := []MemoryBytes{}
	for i in 0 .. regions.len {
		region := regions[if backward { regions.len - i - 1 } else { i }]
		mapping := (*mappings)[region.mapping]
		end := math.min(region.end, mapping.va + mapping.file_size)
		first := math.max(region.start, bounds.first)
		stop := math.min(end, bounds.stop)
		if first >= stop { continue }
		if mapping.file_offset > u64(s.img.data.len)
			|| mapping.file_size > u64(s.img.data.len) - mapping.file_offset {
			return error('Mapped file bytes are truncated.')
		}
		start_in_file := mapping.file_offset + (region.start - mapping.va)
		length := end - region.start
		subject := s.img.data[int(start_in_file)..int(start_in_file + length)]
		C.pcre2_set_offset_limit_8(context, uint(stop - region.start - 1))
		mut offset := if backward { 0 } else { int(first - region.start) }
		mut latest := ?MemoryRegexMatch(none)
		for offset < int(stop - region.start) {
			hit := regex.next(&subject, offset)!
			if hit.end == 0 { break }
			offset = hit.end
			address := region.start + u64(hit.start)
			if address >= stop { break }
			span := memory_span_index(&spans, address)
			if span == spans.len || address < spans[span].start || address % u64(query.alignment) != 0 {
				continue
			}
			if backward {
				latest = hit
				continue
			}
			if origin != none {
				return MemorySearchResults{ matches: [memory_regex_bytes(&subject, hit, region.start, query.include_context)] }
			}
			if matches.len == query.limit {
				return MemorySearchResults{ matches: matches, next: '0x${address:x}' }
			}
			matches << memory_regex_bytes(&subject, hit, region.start, query.include_context)
			if query.stop_at_limit && matches.len == query.limit {
				return MemorySearchResults{ matches: matches, limit_reached: true }
			}
		}
		if hit := latest {
			return MemorySearchResults{ matches: [memory_regex_bytes(&subject, hit, region.start, query.include_context)] }
		}
	}
	return MemorySearchResults{ matches: matches }
}
