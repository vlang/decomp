// SPDX-License-Identifier: MIT
module pipeline

import image
import math

pub struct MemoryRefreshMatch {
pub:
	address    string
	length     int
	encoding   string
	width      int
	unsigned   bool
	byte_order string
	refreshed  bool
}

pub struct MemoryRefreshValue {
pub:
	hex            string
	value          string
	previous_hex   string
	changed        bool
	comparison     int
	target_address string @[omitempty]
}

pub struct MemoryRefreshState {
mut:
	previous  image.Image
	pending   image.Image
	ready     bool
	comparing bool
}

pub fn (mut state MemoryRefreshState) begin(s &Session, target &string) ! {
	state.ready = false
	state.pending = image.Image{}
	state.comparing = *target != ''
	updated := image.open_with_options(if state.comparing { target.clone() } else { s.path.clone() }, &s.options.load)!
	if !state.comparing && (updated.format != s.img.format || updated.arch != s.img.arch) {
		return error('The executable format or architecture changed. Reopen the binary to analyze it.')
	}
	state.pending = updated
	state.ready = true
}

pub fn (mut state MemoryRefreshState) finish() ! {
	if !state.ready { return error('Begin a memory refresh before finishing it.') }
	if !state.comparing { state.previous = state.pending }
	state.pending = image.Image{}
	state.ready = false
}

pub fn (state &MemoryRefreshState) read(s &Session, matches &[]MemoryRefreshMatch) ![]MemoryRefreshValue {
	if !state.ready { return error('Begin a memory refresh before reading matches.') }
	if matches.len > 500 { return error('A refresh batch can contain at most 500 matches.') }
	mut results := []MemoryRefreshValue{cap: matches.len}
	for hit in *matches {
		previous := if hit.refreshed { &state.previous } else { &s.img }
		result := if state.comparing {
			compare_memory_match(previous, &state.pending, s.img.image_base, &hit)
		} else {
			refresh_memory_match(previous, &state.pending, &hit)
		} or {
			return error('Could not refresh ${hit.address}. ${err.msg()}')
		}
		results << result
	}
	return results
}

fn refresh_memory_match(previous &image.Image, pending &image.Image, hit &MemoryRefreshMatch) !MemoryRefreshValue {
	position := memory_search_position(&hit.address, hit.address.starts_with('file:'))!
	return refresh_memory_at(previous, pending, hit, position, position)
}

fn compare_memory_match(previous &image.Image, pending &image.Image, source_base u64, hit &MemoryRefreshMatch) !MemoryRefreshValue {
	position := memory_search_position(&hit.address, hit.address.starts_with('file:'))!
	target := rebase_memory_refresh_position(position, source_base, pending.image_base) or {
		return MemoryRefreshValue{}
	}
	if hit.length <= 0 { return error('The match length is invalid.') }
	if !memory_refresh_range_mapped(pending, target, u64(hit.length)) {
		return MemoryRefreshValue{}
	}
	value := refresh_memory_at(previous, pending, hit, position, target)!
	prefix := if target.file { 'file:' } else { '' }
	return MemoryRefreshValue{ ...value, target_address: '${prefix}0x${target.address:x}' }
}

fn rebase_memory_refresh_position(position MemorySearchPosition, source_base u64, target_base u64) ?MemorySearchPosition {
	if position.file { return position }
	if position.address < source_base {
		offset := source_base - position.address
		if offset > target_base { return none }
		return MemorySearchPosition{ address: target_base - offset }
	}
	offset := position.address - source_base
	if offset > ~u64(0) - target_base { return none }
	return MemorySearchPosition{ address: target_base + offset }
}

fn memory_refresh_range_mapped(img &image.Image, position MemorySearchPosition, length u64) bool {
	if length > ~u64(0) - position.address { return false }
	end := position.address + length
	if position.file {
		if end > u64(img.data.len) { return false }
		for mapping in img.mappings {
			if mapping.file_size > 0 && mapping.file_offset < end && (mapping.file_offset >= position.address
				|| position.address - mapping.file_offset < mapping.file_size) {
				return false
			}
		}
		return true
	}
	mut current := position.address
	for current < end {
		mapping := img.mapping_at(current) or { return false }
		current = mapping.va + mapping.size
	}
	return true
}

fn refresh_memory_at(previous &image.Image, pending &image.Image, hit &MemoryRefreshMatch, position MemorySearchPosition, target MemorySearchPosition) !MemoryRefreshValue {
	if hit.length <= 0 || u64(hit.length) > ~u64(0) - position.address {
		return error('The match length is invalid.')
	}
	query := MemorySearch{ encoding: hit.encoding.clone(), width: hit.width, unsigned: hit.unsigned, byte_order: hit.byte_order.clone() }
	if query.encoding != 'regex' && hit.length > memory_pattern_limit {
		return error('The match is longer than the search pattern limit.')
	}
	if query.encoding in ['decimal', 'float', 'double'] {
		width := numeric_memory_width(&query)
		if width !in [8, 16, 32, 64] || hit.length % (width / 8) != 0 {
			return error('The match length is invalid for its numeric format.')
		}
	}
	preview := math.min(hit.length, memory_regex_preview_size)
	before := read_memory_refresh_bytes(previous, position, preview)!
	after := read_memory_refresh_bytes(pending, target, preview)!
	if query.encoding == 'regex' {
		mut ordering := compare_memory_match_bytes(&after, &before)
		for offset := preview; offset < hit.length; offset += math.min(hit.length - offset, memory_read_limit) {
			part := MemorySearchPosition{ ...position, address: position.address + u64(offset) }
			target_part := MemorySearchPosition{ ...target, address: target.address + u64(offset) }
			length := math.min(hit.length - offset, memory_read_limit)
			old_part := read_memory_refresh_bytes(previous, part, length)!
			new_part := read_memory_refresh_bytes(pending, target_part, length)!
			if ordering == 0 { ordering = compare_memory_match_bytes(&new_part, &old_part) }
		}
		value := memory_regex_value(&after, preview < hit.length)
		return MemoryRefreshValue{
			hex:          after.hex()
			value:        value
			previous_hex: before.hex()
			changed:      ordering != 0
			comparison:   ordering
		}
	}
	comparison := compare_memory_values(&query, &after, &before)
	changed := before != after
	value := memory_match_value(&query, &after) or { '' }
	return MemoryRefreshValue{
		hex:          after.hex()
		value:        value
		previous_hex: before.hex()
		changed:      changed
		comparison:   comparison
	}
}

fn read_memory_refresh_bytes(img &image.Image, position MemorySearchPosition, length int) ![]u8 {
	if !position.file { return img.bytes_at(position.address, u64(length)) }
	end := position.address + u64(length)
	if end > u64(img.data.len) { return error('File offset is outside the executable.') }
	return img.data[int(position.address)..int(end)].clone()
}

fn compare_memory_match_bytes(a &[]u8, b &[]u8) int {
	for i, value in *a {
		if value != (*b)[i] { return int(value) - int((*b)[i]) }
	}
	return 0
}

fn compare_memory_values(query &MemorySearch, a &[]u8, b &[]u8) int {
	if query.encoding !in ['decimal', 'float', 'double'] { return compare_memory_match_bytes(a, b) }
	width := numeric_memory_width(query)
	size := width / 8
	for offset := 0; offset < a.len; offset += size {
		left := memory_numeric_bits(query, a, offset, size)
		right := memory_numeric_bits(query, b, offset, size)
		if query.encoding == 'decimal' {
			if left == right { continue }
			// Flip the sign bit to order two's-complement integers as unsigned.
			mask := if query.unsigned { u64(0) } else { u64(1) << (width - 1) }
			return if (left ^ mask) > (right ^ mask) { 1 } else { -1 }
		}
		value := memory_scan_float(left, size)
		prior := memory_scan_float(right, size)
		if value == prior { continue }
		if math.is_nan(value) { return if math.is_nan(prior) { 0 } else { 1 } }
		return if value > prior { 1 } else { -1 }
	}
	return 0
}

fn memory_scan_float(bits u64, size int) f64 {
	return if size == 4 { f64(math.f32_from_bits(u32(bits))) } else { math.f64_from_bits(bits) }
}
