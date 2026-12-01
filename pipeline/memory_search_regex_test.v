module pipeline

import image

fn test_memory_regex_paginates_with_lookbehind_and_finds_in_both_directions() {
	data := '!ID=7\0OK;!ID=42\nOK;!ID=109'.bytes()
	mut bytes := data.clone()
	bytes << [u8(0xff), `O`, `K`]
	size := u64(bytes.len)
	session := Session{
		img: image.Image{
			data:     bytes
			mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size }]
		}
	}
	query := MemorySearch{
		encoding:        'regex'
		pattern:         r'(?<=!)ID=[0-9]{1,3}.OK'
		limit:           1
		include_context: true
	}
	first := session.search_memory(&query) or { panic(err) }
	assert first.matches[0].address == '0x1001'
	assert first.matches[0].value == r'ID=7\0OK'
	assert first.next == '0x100a'
	second := session.search_memory(&MemorySearch{ ...query, resume: first.next }) or { panic(err) }
	assert second.matches[0].value == r'ID=42\nOK'
	assert second.next == '0x1014'
	forward := session.find_memory(&query, 0x100a, false) or { panic(err) }
	assert forward.matches[0].address == '0x1014'
	assert forward.matches[0].hex == '49443d313039ff4f4b'
	assert forward.matches[0].value == r'ID=109\xffOK'
	back := session.find_memory(&query, 0x100b, true) or { panic(err) }
	assert back.matches[0].address == '0x100a'

	// A selected range is a complete regex subject. It cannot read lookbehind bytes outside it.
	selected := session.search_memory(&MemorySearch{
		...query
		selection_ranges: [MemorySearchRange{ start: 0x1001, end: 0x1008 },
			MemorySearchRange{ start: 0x1009, end: 0x1012 }]
	}) or { panic(err) }
	assert selected.matches.map(it.address) == ['0x100a']
}

fn test_memory_regex_keeps_full_match_length_and_skips_empty_matches() {
	session := Session{
		img: image.Image{
			data:     'a'.repeat(513).bytes()
			mappings: [image.Mapping{ va: 0x1000, size: 0x200000000, file_size: 513 }]
		}
	}
	query := MemorySearch{ encoding: 'regex', pattern: 'a+', limit: 2, include_context: true }
	result := session.search_memory(&query) or { panic(err) }
	assert result.matches.len == 1
	assert result.matches[0].length == 513
	assert result.matches[0].hex == '61'.repeat(256)
	assert result.matches[0].value == 'a'.repeat(256) + '…'
	assert result.next == ''
	empty := session.search_memory(&MemorySearch{ ...query, pattern: '^|b*' }) or { panic(err) }
	assert empty.matches.len == 0
	zero := session.search_memory(&MemorySearch{ ...query, pattern: r'\x00+' }) or { panic(err) }
	assert zero.matches.len == 0
}
