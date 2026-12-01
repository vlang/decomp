module main

fn test_memory_column_filter_groups_and_combines_with_text_filter() {
	first := ServiceMemoryBytes{
		address: '0x1000'
		hex:     '617a'
		length:  2
		context: ServiceMemoryMatchContext{ label: 'Alpha' }
	}
	second := ServiceMemoryBytes{
		address: '0x1010'
		hex:     '6161'
		length:  2
		context: ServiceMemoryMatchContext{ label: 'Other' }
	}
	third := ServiceMemoryBytes{ address: '0x2000', hex: '6120', length: 2 }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.result = ServiceMemorySearch{ matches: [first, second, third] }
	assert app.handle_memory_search_event('memory-search-rule-panel')
	app.memory_search.column_filter.draft = [
		MemoryColumnRule{
			id:      1
			column:  .address
			options: MemoryResultFilterOptions{ mode: .starts_with }
			text:    '0x10'
		},
		MemoryColumnRule{
			id:      2
			column:  .bytes
			options: MemoryResultFilterOptions{ mode: .exact }
			text:    '61 7A'
		},
		MemoryColumnRule{
			id:           3
			column:       .label
			options:      MemoryResultFilterOptions{ mode: .empty }
			starts_group: true
		},
	]
	assert app.memory_search.visible_matches().len == 3
	assert app.handle_memory_search_event('memory-search-rule-apply')
	assert app.memory_search.visible_matches() == [first, third]
	app.edit_memory_match_filter('0x2000')
	assert app.memory_search.visible_matches() == [third]
	assert app.handle_memory_search_event('memory-search-clear-filter')
	assert app.memory_search.visible_matches() == [first, third]
}

fn test_memory_column_filter_replays_and_keeps_applied_rules_on_invalid_draft() {
	first := ServiceMemoryBytes{ address: '0x1000', hex: '6161', length: 2 }
	later := ServiceMemoryBytes{ address: '0x1200', hex: '617a', length: 2 }
	page := ServiceMemorySearch{ matches: [first], next: later.address }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.result = page
	app.memory_search.bulk_request = ServiceRequest{ pattern: '61 ??', op: 'search_memory' }
	assert app.handle_memory_search_event('memory-search-rule-panel')
	assert app.handle_memory_search_event('memory-search-rule-add')
	app.memory_search.column_filter.draft[0].column = .bytes
	app.memory_search.column_filter.draft[0].options.mode = .regex
	app.memory_search.column_filter.draft[0].text = '61 (?=7a)7a'
	assert app.handle_memory_search_event('memory-search-rule-apply')
	assert app.memory_search.table.loading
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.resume == ''
	app.receive_memory_search(Update{ memory_search: page })
	assert app.requests.try_pop(mut request) == .success
	assert request.resume == later.address
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [later] } })
	assert app.memory_search.visible_matches() == [later]

	app.memory_search.column_filter.draft[0].text = '('
	assert app.handle_memory_search_event('memory-search-rule-apply')
	assert app.memory_search.column_filter.error.contains('Rule 1')
	assert app.memory_search.visible_matches() == [later]
	assert app.memory_search.table.rules[0].text == '61 (?=7a)7a'
	app.memory_search.column_filter.draft[0].text = '7a'
	assert app.handle_memory_search_event('memory-search-rule-apply')
	assert app.memory_search.visible_matches().len == 0
	assert app.handle_memory_search_event('memory-search-rule-clear')
	assert app.memory_search.visible_matches() == [first]
	assert app.memory_search.result == page
}
