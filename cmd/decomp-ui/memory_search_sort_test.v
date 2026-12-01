module main

fn test_memory_match_sort_columns_use_deterministic_address_ties() {
	rows := [
		ServiceMemoryBytes{
			address: 'file:0x4'
			hex:     '6161'
			value:   'foo'
			context: ServiceMemoryMatchContext{ label: 'alpha', unit: 'aaa' }
		},
		ServiceMemoryBytes{
			address: '0x10'
			hex:     '6161'
			value:   '2'
			context: ServiceMemoryMatchContext{ label: 'ALPHA', unit: 'Zap' }
		},
		ServiceMemoryBytes{
			address: '0xf'
			hex:     '617a'
			value:   '10'
			context: ServiceMemoryMatchContext{ label: 'beta', unit: 'zap' }
		},
	]
	assert ordered_memory_matches(rows, .address, false).map(it.address) == ['0xf', '0x10', 'file:0x4']
	assert ordered_memory_matches(rows, .bytes, false).map(it.address) == ['0x10', 'file:0x4',
		'0xf']
	assert ordered_memory_matches(rows, .bytes, true).map(it.address) == ['0xf', 'file:0x4', '0x10']
	assert ordered_memory_matches(rows, .value, false).map(it.address) == ['0xf', '0x10', 'file:0x4']
	assert ordered_memory_matches(rows, .label, false).map(it.address) == ['0x10', 'file:0x4',
		'0xf']
	assert ordered_memory_matches(rows, .unit, false).map(it.address) == ['0x10', 'file:0x4', '0xf']
	assert rows[0].address == 'file:0x4'
}

fn test_memory_match_sort_reuses_all_pages_and_preserves_filter_and_selection() {
	first := ServiceMemoryBytes{ address: '0x1000', hex: '617a' }
	second := ServiceMemoryBytes{ address: '0x1001', hex: '6120' }
	later := ServiceMemoryBytes{ address: '0x1010', hex: '6161' }
	page := ServiceMemorySearch{ matches: [first, second], next: later.address }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.bulk_request = ServiceRequest{ pattern: '61 ??', op: 'search_memory' }
	app.memory_search.result = page
	assert app.handle_memory_search_event('memory-search-select:0x1000')
	assert app.handle_memory_search_event('memory-search-sort:bytes')
	assert app.memory_search.busy && app.memory_search.table.loading
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '61 ??' && request.resume == ''
	app.receive_memory_search(Update{ memory_search: page })
	assert app.requests.try_pop(mut request) == .success
	assert request.resume == later.address
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [later] } })
	assert app.memory_search.visible_matches().map(it.address) == [second.address, later.address,
		first.address]
	assert first.address in app.memory_search.selected_matches

	app.edit_memory_match_filter('0x100')
	assert app.memory_search.visible_matches().map(it.address) == [second.address, first.address]
	assert app.handle_memory_search_event('memory-search-sort:bytes')
	assert app.memory_search.visible_matches().map(it.address) == [first.address, second.address]
	assert app.handle_memory_search_event('memory-search-clear-filter')
	assert app.memory_search.visible_matches().map(it.address) == [first.address, later.address,
		second.address]
	assert app.handle_memory_search_event('memory-search-sort:bytes')
	assert !app.memory_search.table.active()
	assert app.memory_search.visible_matches() == page.matches
	assert first.address in app.memory_search.selected_matches
	assert app.requests.try_pop(mut request) == .not_ready
}

fn test_cancel_memory_table_load_restores_original_search_results() {
	hit := ServiceMemoryBytes{ address: '0x1000', hex: '617a' }
	page := ServiceMemorySearch{ matches: [hit], next: '0x1200' }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.bulk_request = ServiceRequest{ pattern: '61 ??', op: 'search_memory' }
	app.memory_search.result = page
	assert app.handle_memory_search_event('memory-search-sort:address')
	assert app.handle_memory_search_event('memory-search-cancel-table-load')
	app.receive_memory_search(Update{ memory_search: page })
	assert !app.memory_search.busy && !app.memory_search.table.active()
	assert app.memory_search.result == page
}
