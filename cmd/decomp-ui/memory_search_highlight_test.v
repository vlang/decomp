module main

fn test_memory_search_highlights_follow_returned_pages_and_skip_removed_rows() {
	mut app := Workbench{
		page:   .memory_search
		format: 'ELF'
	}
	app.memory_search.pattern = '61 61'
	app.request_memory_search(.first)
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{
			matches: [ServiceMemoryBytes{ address: '0x1001', length: 3 }]
			next:    '0x1003'
		}
	})
	app.request_memory_search(.next)
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{
			matches: [ServiceMemoryBytes{ address: '0x1003', length: 3 },
				ServiceMemoryBytes{ address: 'file:0x1003', length: 1 }]
		}
	})
	page := MemoryPage{ start: 0x1000, length: 8 }
	assert app.memory_search.memory_highlight_mask(page, false) ==
		[false, true, true, true, true, true, false, false]
	assert app.memory_search.memory_highlight_mask(page, true) ==
		[false, false, false, true, false, false, false, false]
	assert app.memory_search.memory_highlight_mask(MemoryPage{ start: 0x1005, length: 2 },
		false) == [true, false]
	assert app.handle_memory_search_event('memory-search-select:0x1003')
	assert app.handle_memory_search_event('memory-search-remove-selected')
	assert app.memory_search.memory_highlight_mask(page, false) ==
		[false, true, true, true, false, false, false, false]
	assert app.handle_memory_search_event('memory-search-highlight-matches')
	assert app.memory_search.memory_highlight_mask(page, false).len == 0
	app.page = .memory
	assert app.handle_memory_event('memory-highlight-matches')
	assert app.memory_search.memory_highlight_mask(page, false)[1]
	app.memory_search.clear_results()
	assert app.memory_search.memory_highlight_mask(page, false).len == 0
}

fn test_memory_search_highlights_cover_combined_rows_and_use_current_directional_lengths() {
	mut view := MemorySearchView{
		combined:         true
		combined_rows:    [ServiceMemoryBytes{ address: '0x1000', length: 1 },
			ServiceMemoryBytes{ address: '0x3000', length: 2 }]
		highlights_dirty: true
	}
	page := MemoryPage{ start: 0x3000, length: 4 }
	assert view.memory_highlight_mask(page, false) == [true, true, false, false]
	view.add_find_match(ServiceMemoryBytes{ address: '0x3000', length: 3 })
	assert view.memory_highlight_mask(page, false) == [true, true, true, false]
}

fn test_memory_search_highlights_only_matched_instruction_byte_pairs() {
	text := '; résumé @ 0x1000\n' +
		'  0x1000  b811223344                     mov eax, 0x44332211\n' +
		'  0x1005  c3                             ret\n'
	listing := highlight_code(text, .disassembly)
	mut view := MemorySearchView{}
	view.record_highlight_page([
		ServiceMemoryBytes{ address: '0x1001', length: 1 },
		ServiceMemoryBytes{ address: '0x1004', length: 2 },
		ServiceMemoryBytes{ address: 'file:0x1000', length: 5 },
	])
	highlighted := view.highlight_listing(listing)
	assert highlighted.runs.map(it.text).join('') == text
	assert highlighted.runs.filter(it.style.background_color == memory_match_bg).map(it.text) ==
		['11', '44', 'c3']
	assert run_color(highlighted, 'mov') == code_theme().keyword
	assert run_color(highlighted, '0x44332211') == code_theme().number

	view.show_highlights = false
	assert view.highlight_listing(listing).runs == listing.runs
	view.show_highlights = true
	assert view.highlight_listing(listing).runs == highlighted.runs
	view.result = ServiceMemorySearch{ matches: [ServiceMemoryBytes{ address: '0x1004', length: 2 }] }
	assert view.handle_match_selection('memory-search-select:0x1004')
	assert view.handle_match_selection('memory-search-remove-selected')
	assert view.highlight_listing(listing).runs.filter(it.style.background_color == memory_match_bg).map(it.text) ==
		['11']
	view.clear_results()
	assert view.highlight_listing(listing).runs == listing.runs
}
