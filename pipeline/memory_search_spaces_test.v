module pipeline

import image

fn test_search_regions_page_and_find_across_distinct_address_spaces() {
	s := Session{
		img: image.Image{
			data:     'QAAQAAQQ'.bytes()
			mappings: [
				image.Mapping{ va: 0x1000, size: 2, file_offset: 1, file_size: 2 },
				image.Mapping{ va: 0x2000, size: 1, file_offset: 4, file_size: 1 },
			]
		}
	}
	query := MemorySearch{ pattern: '41', limit: 3, regions: ['loaded', 'file'] }
	first := s.search_memory(&query) or { panic(err) }
	assert first.matches.map(it.address) == ['0x1000', '0x1001', '0x2000']
	assert first.next == 'file:0x5'
	second := s.search_memory(&MemorySearch{ ...query, resume: first.next, include_context: true }) or {
		panic(err)
	}
	assert second.matches.map(it.address) == ['file:0x5']
	assert second.next == ''
	context := second.matches[0].context or { panic('Missing file data context') }
	assert context.unit == 'Unmapped file data'
	capped := s.search_memory(&MemorySearch{
		...query
		limit:           4
		stop_at_limit:   true
		include_context: true
	}) or { panic(err) }
	assert capped.matches.map(it.address) == ['0x1000', '0x1001', '0x2000', 'file:0x5']
	assert capped.limit_reached && capped.next == ''
	file_context := capped.matches.last().context or { panic('Missing file data context') }
	assert file_context.unit == 'Unmapped file data'

	next := s.find_memory_at(&query, '0x2000', false) or { panic(err) }
	assert next.matches.map(it.address) == ['file:0x5']
	previous := s.find_memory_at(&query, 'file:0x5', true) or { panic(err) }
	assert previous.matches.map(it.address) == ['0x2000']

	regex := s.search_memory(&MemorySearch{
		pattern:          'A'
		encoding:         'regex'
		limit:            4
		regions:          ['loaded', 'file']
		selection_ranges: [MemorySearchRange{ start: 4, end: 8, file: true },
			MemorySearchRange{ start: 0x1001, end: 0x1002 }]
	}) or { panic(err) }
	assert regex.matches.map(it.address) == ['0x1001', 'file:0x5']
	file := s.unmapped_file_bytes(5, 3) or { panic(err) }
	assert file.hex == '415151'
	if _ := s.unmapped_file_bytes(3, 2) { panic('Read crossed loaded file bytes') }
}

fn test_capped_search_stops_before_reading_later_mappings() {
	s := Session{
		img: image.Image{
			data:     'AA'.bytes()
			mappings: [
				image.Mapping{ va: 0x1000, size: 2, file_size: 2 },
				image.Mapping{ va: 0x2000, size: 1, file_offset: 2, file_size: 1 },
			]
		}
	}
	for query in [MemorySearch{ pattern: '41', limit: 2 },
		MemorySearch{ pattern: 'A', encoding: 'regex', limit: 2 }] {
		if _ := s.search_memory(&query) { panic('Default paging should inspect the next mapping') }
		capped := s.search_memory(&MemorySearch{ ...query, stop_at_limit: true }) or { panic(err) }
		assert capped.matches.map(it.address) == ['0x1000', '0x1001']
		assert capped.limit_reached && capped.next == ''
	}
}
