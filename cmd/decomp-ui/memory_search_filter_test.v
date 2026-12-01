module main

fn test_memory_result_filter_reads_all_pages_of_the_applied_search() {
	first := ServiceMemoryBytes{ address: '0x1000', length: 2, hex: '6161' }
	later := ServiceMemoryBytes{
		address: '0x1200'
		length:  2
		hex:     '6162'
		context: ServiceMemoryMatchContext{ label: 'Résumé', unit: 'Named data' }
	}
	page := ServiceMemorySearch{ matches: [first], next: later.address }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.pattern = '61 ??'
	app.request_memory_search(.first)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	app.receive_memory_search(Update{ memory_search: page })
	app.memory_search.pattern = 'ff'
	app.memory_search.query_edited()

	app.edit_memory_match_filter('résum')
	assert app.memory_search.busy && app.memory_search.table.loading
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '61 ??' && request.resume == ''
	app.receive_memory_search(Update{ memory_search: page })
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '61 ??' && request.resume == later.address
	app.edit_memory_match_filter('RÉSUMÉ')
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [later] } })
	assert !app.memory_search.busy
	assert app.memory_search.visible_matches().map(it.address) == [later.address]
	assert app.memory_search.result == page
	assert app.memory_search.memory_highlight_mask(MemoryPage{ start: 0x1200, length: 2 },
		false) == [true, true]

	app.edit_memory_match_filter('61 62')
	assert app.memory_search.visible_matches().map(it.address) == [later.address]
	assert app.requests.try_pop(mut request) == .not_ready
	assert app.handle_memory_search_event('memory-search-select-all')
	assert app.memory_search.selected_matches.len == 1
	assert later.address in app.memory_search.selected_matches
	assert app.handle_memory_search_event('memory-search-remove-selected')
	assert app.memory_search.visible_matches().len == 0
	assert app.memory_search.memory_highlight_mask(MemoryPage{ start: 0x1200, length: 2 },
		false).len == 0
	assert app.handle_memory_search_event('memory-search-clear-filter')
	assert app.memory_search.visible_matches().map(it.address) == [first.address]
	assert app.memory_search.result.next == later.address
}

fn test_combined_result_filter_uses_all_rows_and_respects_directional_replacements() {
	earlier := ServiceMemoryBytes{
		address: '0x1000'
		length:  1
		hex:     '2a'
		value:   '42'
	}
	later := ServiceMemoryBytes{
		address: 'file:0x1000'
		length:  1
		hex:     '30'
		context: ServiceMemoryMatchContext{ unit: 'Unmapped file bytes' }
	}
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.combined = true
	app.memory_search.combined_rows = [earlier, later]
	app.memory_search.result = ServiceMemorySearch{ matches: [earlier] }
	app.edit_memory_match_filter('FILE:0X')
	assert app.memory_search.visible_matches().map(it.address) == [later.address]
	app.edit_memory_match_filter('unmapped')
	assert app.memory_search.visible_matches().map(it.address) == [later.address]
	app.edit_memory_match_filter('42')
	assert app.memory_search.visible_matches().map(it.address) == [earlier.address]
	assert app.handle_memory_search_event('memory-search-select-all')
	app.memory_search.add_find_match(ServiceMemoryBytes{ ...earlier, hex: '24', value: '36' })
	assert app.memory_search.visible_matches().len == 0
	assert app.memory_search.selected_matches.len == 0
	app.edit_memory_match_filter('36')
	assert app.memory_search.visible_matches().map(it.address) == [earlier.address]
}

fn test_cancelling_result_filter_preserves_bulk_page() {
	first := ServiceMemoryBytes{ address: '0x1000', length: 1, hex: '61' }
	page := ServiceMemorySearch{ matches: [first], next: '0x1200' }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.bulk_request = ServiceRequest{ pattern: '61', op: 'search_memory' }
	app.memory_search.result = page
	app.edit_memory_match_filter('1000')
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert app.handle_memory_search_event('memory-search-clear-filter')
	app.receive_memory_search(Update{ memory_search: page })
	assert app.memory_search.result == page
	assert app.memory_search.visible_matches() == [first]
	assert !app.memory_search.busy && !app.memory_search.table.loading
	assert app.requests.try_pop(mut request) == .not_ready
}
