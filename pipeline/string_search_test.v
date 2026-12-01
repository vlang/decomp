// SPDX-License-Identifier: MIT
module pipeline

import dataindex
import image

fn test_string_pages_filter_full_values_and_keep_previews_valid() {
	prefix := 'A'.repeat(255)
	long := prefix + 'É LONG-STRING-END'
	wide := [u8(67), 0, 65, 0, 70, 0, 201, 0]
	mut bytes := 'message'.bytes()
	bytes << wide
	bytes << long.bytes()
	data := dataindex.Index{
		strings: [
			dataindex.StringEntry{ va: 0x1000, len: 7, encoding: .utf8 },
			dataindex.StringEntry{ va: 0x1007, len: 8, encoding: .utf16, referenced: true },
			dataindex.StringEntry{ va: 0x100f, len: long.len, encoding: .utf8, referenced: true },
		]
	}
	s := Session{
		img: image.Image{
			data:     bytes
			mappings: [image.Mapping{ va: 0x1000, size: u64(15 + long.len), file_size: u64(15 + long.len) }]
		}
	}
	first := s.string_page(&data, &StringSearch{ limit: 1 }) or { panic(err) }
	assert first.total == 3 && first.strings[0].value == 'message'
	wide_page := s.string_page(&data, &StringSearch{
		query:           'café'
		encoding:        'utf16'
		referenced_only: true
		limit:           1
	}) or { panic(err) }
	assert wide_page.total == 1 && wide_page.strings[0].value == 'CAFÉ'
	last := s.string_page(&data, &StringSearch{ cursor: 2, limit: 1 }) or { panic(err) }
	assert last.total == 3 && last.strings[0].truncated && last.strings[0].value == prefix
	filtered := s.string_page(&data, &StringSearch{ query: 'long-string-end', limit: 1 }) or {
		panic(err)
	}
	assert filtered.total == 1 && filtered.strings[0].address == '0x100f'
	encoding := 'utf8'
	details := s.string_details(&data, 0x100f, &encoding) or { panic(err) }
	assert !details.truncated && details.value == long
	wrong_encoding := 'utf16'
	if _ := s.string_details(&data, 0x100f, &wrong_encoding) {
		assert false
	}
	if _ := s.string_page(&data, &StringSearch{ cursor: 4, limit: 1 }) {
		assert false
	}
}
