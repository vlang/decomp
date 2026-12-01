// SPDX-License-Identifier: MIT
module pipeline

import math
import strconv

#include <stdlib.h>

fn C.strtof(&char, &&char) f32
fn C.strtod(&char, &&char) f64

fn decimal_memory_bits(text &string, width int, unsigned bool) !u64 {
	negative := text.starts_with('-')
	start := if negative || text.starts_with('+') { 1 } else { 0 }
	digits := (*text)[start..]
	mode := if unsigned { 'unsigned' } else { 'signed' }
	message := '${*text} is outside the ${mode} ${width}-bit decimal range or is not a decimal integer.'
	magnitude := strconv.parse_uint(digits, 10, width) or { return error(message) }
	if unsigned {
		if negative { return error(message) }
		return magnitude
	}
	sign_bit := u64(1) << (width - 1)
	if negative {
		if magnitude > sign_bit { return error(message) }
		return u64(0) - magnitude
	}
	if magnitude >= sign_bit { return error(message) }
	return magnitude
}

fn floating_memory_bits(text &string, single bool) !u64 {
	// Parse at the target precision so decimal-to-f32 conversion rounds once.
	// The resident CLI uses the C locale for decimal parsing.
	token := text.clone()
	start := &char(token.str)
	mut end := &char(unsafe { nil })
	mut bits := u64(0)
	if single {
		value := C.strtof(start, &end)
		bits = if math.is_nan(f64(value)) { u64(0x7fc00000) } else { u64(math.f32_bits(value)) }
	} else {
		value := C.strtod(start, &end)
		bits = if math.is_nan(value) { u64(0x7ff8000000000000) } else { math.f64_bits(value) }
	}
	if end == start || end != unsafe { start + token.len } {
		return error('Invalid floating-point value ${*text}.')
	}
	return bits
}

fn numeric_memory_width(query &MemorySearch) int {
	return match query.encoding {
		'float' { 32 }
		'double' { 64 }
		else {
			if query.width == 0 { 32 } else { query.width }
		}
	}
}

fn numeric_memory_pattern(query &MemorySearch) ![]MaskedByte {
	width := numeric_memory_width(query)
	if width !in [8, 16, 32, 64] { return error('Decimal width must be 8, 16, 32, or 64 bits.') }
	if query.byte_order !in ['', 'little', 'big'] {
		return error('Byte order must be little or big.')
	}
	bytes := width / 8
	mut result := []MaskedByte{}
	for token in query.pattern.fields() {
		bits := if query.encoding == 'decimal' {
			decimal_memory_bits(&token, width, query.unsigned)!
		} else {
			floating_memory_bits(&token, query.encoding == 'float')!
		}
		for i in 0 .. bytes {
			index := if query.byte_order == 'big' { bytes - i - 1 } else { i }
			result << MaskedByte{ value: u8(bits >> (index * 8)), mask: 0xff }
		}
		if result.len > memory_pattern_limit { break }
	}
	return result
}
