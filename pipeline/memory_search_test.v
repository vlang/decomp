module pipeline

import discover
import image
import project
import x86

fn test_memory_match_values_decode_bytes_and_preserve_signed_zero() {
	cases := [
		MemorySearch{ pattern: '-128 127', encoding: 'decimal', width: 8 },
		MemorySearch{ pattern: '-9223372036854775808', encoding: 'decimal', width: 64, byte_order: 'big' },
		MemorySearch{ pattern: '18446744073709551615', encoding: 'decimal', width: 64, unsigned: true },
		MemorySearch{ pattern: '3.14 -0.0', encoding: 'float' },
		MemorySearch{ pattern: '1.25 -Infinity NaN', encoding: 'double', byte_order: 'big' },
		MemorySearch{ pattern: r'Wide\t🧪\0', encoding: 'utf16be', escape_sequences: true },
		MemorySearch{ pattern: r'A\\B\x01', encoding: 'ascii', escape_sequences: true },
	]
	expected := ['-128, 127', '-9223372036854775808', '18446744073709551615', '3.14, -0.0',
		'1.25, -Infinity, NaN', r'Wide\t🧪\0', r'A\\B\x01']
	for i in 0 .. cases.len {
		query := &cases[i]
		pattern := parse_memory_pattern(query) or { panic(err) }
		bytes := pattern.map(it.value)
		value := memory_match_value(query, &bytes) or { panic(err) }
		assert value == expected[i]
	}
}

fn test_memory_match_context_reports_exact_labels_and_containing_units() {
	s := Session{
		img:         image.Image{
			data:     []u8{len: 6}
			mappings: [image.Mapping{ va: 0x1000, size: 6, file_size: 6 }]
			symbols:  [image.Symbol{ address: 0x1002, size: 2, kind: .object, name: 'original' }]
		}
		program:     discover.Program{
			functions: [discover.Function{
				address:      0x1000
				name:         'entry'
				instructions: [x86.Instruction{ address: 0x1000, length: 2, text: 'sample instruction' }]
			}]
		}
		annotations: {
			'global:0x1002': project.Facts{ name: 'renamed' }
		}
	}
	result := s.search_memory(&MemorySearch{ pattern: '00', limit: 5, include_context: true }) or {
		panic(err)
	}
	assert result.next == '0x1005'
	entry := result.matches[0].context or { panic('missing entry context') }
	assert entry.label == 'entry' && entry.kind == 'instruction'
	middle := result.matches[1].context or { panic('missing instruction context') }
	assert middle.label == '' && middle.unit == 'sample instruction' && middle.unit_address == '0x1000'
	object := result.matches[2].context or { panic('missing data context') }
	assert object.label == 'renamed' && object.kind == 'defined'
	inside := result.matches[3].context or { panic('missing object context') }
	assert inside.label == '' && inside.unit_address == '0x1002'
	undefined := result.matches[4].context or { panic('missing undefined context') }
	assert undefined.kind == 'undefined' && undefined.unit_address == ''
}

fn test_memory_code_types_filter_match_starts_before_pagination() {
	s := Session{
		img:     image.Image{
			data:     []u8{len: 8}
			mappings: [image.Mapping{ va: 0x1000, size: 0x200000000, file_size: 8 }]
			symbols:  [image.Symbol{ address: 0x1002, size: 4, kind: .object }]
		}
		program: discover.Program{
			functions: [discover.Function{
				address:      0x1001
				instructions: [x86.Instruction{ address: 0x1001, length: 2 }]
			}]
		}
	}
	query := MemorySearch{ pattern: '00 00', limit: 1 }
	instructions := s.search_memory(&MemorySearch{
		...query
		start:      '0x1002'
		code_types: ['instruction']
	}) or { panic(err) }
	assert instructions.matches.map(it.address) == ['0x1002']
	assert instructions.next == ''
	defined := MemorySearch{ ...query, code_types: ['defined'] }
	first := s.search_memory(&defined) or { panic(err) }
	assert first.matches.map(it.address) == ['0x1003']
	assert first.next == '0x1004'
	last := s.find_memory(&defined, 0x200001000, true) or { panic(err) }
	assert last.matches.map(it.address) == ['0x1005']
	undefined := s.find_memory(&MemorySearch{ pattern: '00 00', code_types: ['undefined'] },
		0x1000, false) or { panic(err) }
	assert undefined.matches.map(it.address) == ['0x1006']
}

fn test_find_memory_respects_origin_direction_and_full_match_bounds() {
	s := Session{
		img: image.Image{
			data:     [u8(0xba), 0xba, 0xba, 0xf5, 0xba, 0xba, 0]
			mappings: [
				image.Mapping{ va: 0x1000, size: 8, file_size: 4 },
				image.Mapping{ va: 0x1020, size: 3, file_size: 3, file_offset: 4 },
			]
		}
	}
	query := MemorySearch{ pattern: 'b? ba' }
	forward := s.find_memory(&query, 0x1000, false) or { panic(err) }
	assert forward.matches.map(it.address) == ['0x1001']
	assert forward.next == ''
	backward := s.find_memory(&query, 0x1001, true) or { panic(err) }
	assert backward.matches.map(it.address) == ['0x1000']
	across_gap := s.find_memory(&query, 0x1020, true) or { panic(err) }
	assert across_gap.matches.map(it.address) == ['0x1001']
	bounded := s.find_memory(&MemorySearch{ ...query, end: '0x1021' }, ~u64(0), true) or {
		panic(err)
	}
	assert bounded.matches.map(it.address) == ['0x1001']
	empty := s.find_memory(&query, ~u64(0), false) or { panic(err) }
	assert empty.matches.len == 0
	start := s.find_memory(&query, 0, true) or { panic(err) }
	assert start.matches.len == 0
	zero := s.find_memory(&MemorySearch{ pattern: '00 00', alignment: 2 }, 0x1008, true) or {
		panic(err)
	}
	assert zero.matches.map(it.address) == ['0x1006']
	straddles := s.find_memory(&MemorySearch{ pattern: 'f5 00' }, 0x1004, true) or { panic(err) }
	assert straddles.matches.map(it.address) == ['0x1003']
}

fn test_hex_patterns_apply_byte_order_to_each_group_and_carry_masks() {
	query := MemorySearch{ pattern: '1234\tA.B\r\n. ? 56', encoding: 'hex' }
	entered := parse_memory_pattern(&query) or { panic(err) }
	assert entered.map(it.value).hex() == '12340a0b000056'
	assert entered.map(it.mask).hex() == 'ffffff0f0000ff'
	little := parse_memory_pattern(&MemorySearch{ ...query, byte_order: 'little' }) or { panic(err) }
	assert little.map(it.value).hex() == '34120b0a000056'
	assert little.map(it.mask).hex() == 'ffff0fff0000ff'
}

fn test_memory_search_preserves_overlapping_hits_across_pages() {
	s := Session{
		img: image.Image{
			data:     [u8(0xba), 0xba, 0xba, 0xba, 0xf5, 0x61]
			mappings: [
				image.Mapping{ va: 0x1000, size: 5, file_size: 5 },
				image.Mapping{ va: 0x1005, size: 1, file_size: 1, file_offset: 5 },
			]
		}
	}
	first := s.search_memory(&MemorySearch{ pattern: 'b? ?a', limit: 2 }) or { panic(err) }
	assert first.matches.map(it.address) == ['0x1000', '0x1001']
	assert first.next == '0x1002'
	second := s.search_memory(&MemorySearch{ pattern: 'b? ?a', limit: 2, resume: first.next }) or {
		panic(err)
	}
	assert second.matches.map(it.address) == ['0x1002']
	assert second.matches[0].hex == 'baba'
	assert second.next == ''
	crossing := s.search_memory(&MemorySearch{ pattern: 'f5 61', limit: 2 }) or { panic(err) }
	assert crossing.matches.len == 0
}

fn test_memory_search_respects_disjoint_selection_across_pages_and_directions() {
	s := Session{
		img: image.Image{
			data:     []u8{len: 10}
			mappings: [image.Mapping{ va: 0x1000, size: 8, file_size: 8 },
				image.Mapping{ va: 0x2000, size: 2, file_size: 2, file_offset: 8 }]
		}
	}
	query := MemorySearch{
		pattern:          '00 00'
		limit:            2
		selection_ranges: [MemorySearchRange{ start: 0x2000, end: 0x2002 },
			MemorySearchRange{ start: 0x1005, end: 0x1007 },
			MemorySearchRange{ start: 0x1001, end: 0x1003 },
			MemorySearchRange{ start: 0x1000, end: 0x1001 }]
	}
	first := s.search_memory(&query) or { panic(err) }
	assert first.matches.map(it.address) == ['0x1000', '0x1001']
	assert first.next == '0x1005'
	second := s.search_memory(&MemorySearch{ ...query, resume: first.next }) or { panic(err) }
	assert second.matches.map(it.address) == ['0x1005', '0x2000']
	assert second.next == ''
	next := s.find_memory(&query, 0x1001, false) or { panic(err) }
	assert next.matches.map(it.address) == ['0x1005']
	previous := s.find_memory(&query, 0x1005, true) or { panic(err) }
	assert previous.matches.map(it.address) == ['0x1001']
}

fn test_memory_search_zero_fill_and_utf16le() {
	s := Session{
		img: image.Image{
			data:     [u8(0x3e), 0xd8, 0xea, 0xdd, 0xf5]
			mappings: [image.Mapping{ va: 0x1000, size: 0x200000000, file_size: 5 }]
		}
	}
	text := s.search_memory(&MemorySearch{ pattern: '🧪', encoding: 'utf16le', limit: 2 }) or { panic(err) }
	assert text.matches.map(it.address) == ['0x1000']
	assert text.matches[0].hex == '3ed8eadd'
	boundary := s.search_memory(&MemorySearch{ pattern: 'f5 00 00', limit: 2 }) or { panic(err) }
	assert boundary.matches.map(it.address) == ['0x1004']
	assert boundary.matches[0].hex == 'f50000'
	tail := s.search_memory(&MemorySearch{ pattern: '00 00', start: '0x200000ffc', limit: 2 }) or { panic(err) }
	assert tail.matches.map(it.address) == ['0x200000ffc', '0x200000ffd']
	assert tail.next == '0x200000ffe'
}

fn test_binary_search_aligns_by_virtual_address_and_resumes_at_the_next_hit() {
	s := Session{
		img: image.Image{
			data:     [u8(0x83), 0x03, 0x83, 0x03, 0x87, 0x03, 0x8b, 0x03, 0x83, 0x03, 0x81, 0x03]
			mappings: [image.Mapping{ va: 0x1001, size: 12, file_size: 12 }]
		}
	}
	query := MemorySearch{ pattern: '1000??.1 11', encoding: 'binary', limit: 1, alignment: 3 }
	first := s.search_memory(&query) or { panic(err) }
	assert first.matches.map(it.address) == ['0x1005']
	assert first.matches[0].hex == '8703'
	assert first.next == '0x100b'
	next := s.search_memory(&MemorySearch{ ...query, resume: first.next }) or { panic(err) }
	assert next.matches.map(it.address) == ['0x100b']
	assert next.matches[0].hex == '8103'
	assert next.next == ''
}

fn test_numeric_patterns_preserve_width_sign_endianness_and_float_rounding() {
	queries := [
		MemorySearch{ pattern: '-32768 4660', encoding: 'decimal', width: 16 },
		MemorySearch{ pattern: '-32768 4660', encoding: 'decimal', width: 16, byte_order: 'big' },
		MemorySearch{ pattern: '18446744073709551615', encoding: 'decimal', width: 64, unsigned: true },
		MemorySearch{ pattern: '1.0000000596046447753906250000000000000001 -0.0', encoding: 'float' },
		MemorySearch{ pattern: '-1.25', encoding: 'double', byte_order: 'big' },
	]
	expected := ['00803412', '80001234', 'ffffffffffffffff', '0100803f00000080', 'bff4000000000000']
	for i, query in queries {
		pattern := parse_memory_pattern(&query) or { panic(err) }
		assert pattern.map(it.value).hex() == expected[i]
		assert pattern.all(it.mask == 0xff)
	}
}

fn test_text_patterns_decode_escapes_and_mask_only_ascii_letters() {
	query := MemorySearch{
		pattern:          r' Ła\t\uD83E\uDDEA\0'
		encoding:         'utf16be'
		ignore_case:      true
		escape_sequences: true
	}
	wide := parse_memory_pattern(&query) or { panic(err) }
	assert wide.map(it.value).hex() == '0020014100410009d83eddea0000'
	assert wide.map(it.mask).hex() == 'ffffffffffdfffffffffffffffff'
	utf8 := parse_memory_pattern(&MemorySearch{
		pattern:     'Étag'
		encoding:    'utf8'
		ignore_case: true
	}) or { panic(err) }
	assert utf8.map(it.value).hex() == 'c389544147'
	assert utf8.map(it.mask).hex() == 'ffffdfdfdf'
	ascii := MemorySearch{ pattern: r'\\\x4a\U00000030\q', encoding: 'ascii', escape_sequences: true }
	escaped := parse_memory_pattern(&ascii) or { panic(err) }
	assert escaped.map(it.value).hex() == '5c4a305c71'
	literal := parse_memory_pattern(&MemorySearch{ ...ascii, escape_sequences: false }) or { panic(err) }
	assert literal.map(it.value) == ascii.pattern.bytes()
}
