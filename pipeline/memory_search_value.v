// SPDX-License-Identifier: MIT
module pipeline

import encoding.utf16
import math
import strings

fn memory_match_value(query &MemorySearch, bytes &[]u8) !string {
	return match query.encoding {
		'ascii', 'utf8' { display_memory_text(bytes.bytestr()) }
		'utf16le' { display_memory_text(utf16.decode_le(bytes.clone())!) }
		'utf16be' { display_memory_text(utf16.decode_be(bytes.clone())!) }
		'decimal', 'float', 'double' { numeric_memory_value(query, bytes) }
		else { '' }
	}
}

fn display_memory_text(text string) string {
	mut out := strings.new_builder(text.len)
	for character in text.runes() {
		escape := match character {
			0 { r'\0' }
			7 { r'\a' }
			8 { r'\b' }
			9 { r'\t' }
			10 { r'\n' }
			11 { r'\v' }
			12 { r'\f' }
			13 { r'\r' }
			92 { r'\\' }
			0x2028, 0x2029 { '\\u${u32(character):04x}' }
			else {
				if character < 32 || character in 0x7f .. 0xa0 {
					'\\x${u32(character):02x}'
				} else {
					''
				}
			}
		}
		if escape == '' {
			out.write_rune(character)
		} else {
			out.write_string(escape)
		}
	}
	return out.str()
}

// Match length and width were checked when the search pattern was built.
fn numeric_memory_value(query &MemorySearch, bytes &[]u8) string {
	width := numeric_memory_width(query)
	size := width / 8
	mut values := []string{cap: bytes.len / size}
	for offset := 0; offset < bytes.len; offset += size {
		value := memory_numeric_bits(query, bytes, offset, size)
		if query.encoding == 'decimal' {
			shift := 64 - width
			values << if query.unsigned {
				value.str()
			} else {
				(i64(value << shift) >> shift).str()
			}
		} else {
			values << floating_memory_value(value, query.encoding == 'float')
		}
	}
	return values.join(', ')
}

fn memory_numeric_bits(query &MemorySearch, bytes &[]u8, offset int, size int) u64 {
	mut value := u64(0)
	for i in 0 .. size {
		position := if query.byte_order == 'big' { size - i - 1 } else { i }
		value |= u64((*bytes)[offset + i]) << (position * 8)
	}
	return value
}

fn floating_memory_value(bits u64, single bool) string {
	value := if single { f64(math.f32_from_bits(u32(bits))) } else { math.f64_from_bits(bits) }
	if math.is_nan(value) { return 'NaN' }
	if math.is_inf(value, 0) { return if value < 0 { '-Infinity' } else { 'Infinity' } }
	return if single { f32(value).str() } else { value.str() }
}
