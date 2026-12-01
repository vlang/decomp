// SPDX-License-Identifier: MIT
module pipeline

import encoding.utf16

fn memory_text_escape(units []u16, index int) (u16, int) {
	match units[index] {
		`a` { return 7, 1 }
		`b` { return 8, 1 }
		`f` { return 12, 1 }
		`n` { return 10, 1 }
		`r` { return 13, 1 }
		`t` { return 9, 1 }
		`v` { return 11, 1 }
		`0` { return 0, 1 }
		`\\` { return `\\`, 1 }
		else {}
	}
	digits := match units[index] {
		`x` { 2 }
		`u` { 4 }
		`U` { 8 }
		else { return 0, 0 }
	}
	end := index + 1 + digits
	if end > units.len { return 0, 0 }
	mut value := u32(0)
	for unit in units[index + 1..end] {
		if unit > 0x7f { return 0, 0 }
		nibble := hex_nibble(u8(unit)) or { return 0, 0 }
		value = (value << 4) | u32(nibble)
	}
	if value > 0xffff { return 0, 0 }
	return u16(value), digits + 1
}

fn unescape_memory_text(input &string) !string {
	// Decode escapes as UTF-16 units so two escaped surrogates form one character.
	units := utf16.encode(input.clone())
	mut decoded := []u16{cap: units.len}
	mut index := 0
	for index < units.len {
		if units[index] == `\\` && index + 1 < units.len {
			value, length := memory_text_escape(units, index + 1)
			if length > 0 {
				decoded << value
				index += length + 1
				continue
			}
		}
		decoded << units[index]
		index++
	}
	return utf16.decode_strict(decoded)
}

fn text_memory_pattern(query &MemorySearch) ![]MaskedByte {
	text := if query.escape_sequences {
		unescape_memory_text(&query.pattern)!
	} else {
		query.pattern.clone()
	}
	bytes := match query.encoding {
		'utf16le' { utf16.encode_le(text) }
		'utf16be' { utf16.encode_be(text) }
		else { text.bytes() }
	}
	if query.encoding == 'ascii' && bytes.any(it > 0x7f) {
		return error('ASCII search requires ASCII characters. Select UTF-8 or UTF-16 for other characters.')
	}
	wide := query.encoding in ['utf16le', 'utf16be']
	low_index := if query.encoding == 'utf16be' { 1 } else { 0 }
	mut pattern := []MaskedByte{cap: bytes.len}
	for index, value in bytes {
		ascii_letter := (value >= `A` && value <= `Z`) || (value >= `a` && value <= `z`)
		mask := if query.ignore_case && ascii_letter
			&& (!wide || (index % 2 == low_index && bytes[index ^ 1] == 0)) {
			u8(0xdf)
		} else {
			u8(0xff)
		}
		pattern << MaskedByte{ value: value & mask, mask: mask }
	}
	return pattern
}
