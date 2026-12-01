module main

fn test_memory_result_filter_modes_use_complete_cells_and_case_settings() {
	first := ServiceMemoryBytes{
		address: '0x1000'
		hex:     '617a'
		length:  2
		context: ServiceMemoryMatchContext{ label: 'Résumé' }
	}
	second := ServiceMemoryBytes{
		address: '0x1002'
		hex:     '6161'
		length:  2
		context: ServiceMemoryMatchContext{ label: 'My résumé' }
	}
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.result = ServiceMemorySearch{ matches: [first, second] }
	app.edit_memory_match_filter('RÉSUMÉ')
	assert app.memory_search.visible_matches() == [first, second]
	assert app.handle_memory_search_event('memory-search-filter-options')
	assert app.handle_memory_search_event('memory-search-filter-mode:starts_with')
	assert app.memory_search.visible_matches() == [first]
	assert app.handle_memory_search_event('memory-search-filter-case')
	assert app.memory_search.visible_matches().len == 0
	assert app.handle_memory_search_event('memory-search-filter-invert')
	assert app.memory_search.visible_matches() == [first, second]
	assert app.handle_memory_search_event('memory-search-filter-invert')
	assert app.handle_memory_search_event('memory-search-filter-mode:exact')
	app.edit_memory_match_filter('61 7a')
	assert app.memory_search.visible_matches() == [first]
	app.edit_memory_match_filter('7a')
	assert app.memory_search.visible_matches().len == 0
}

fn test_memory_result_filter_combines_quoted_terms_across_cells() {
	first := ServiceMemoryBytes{
		address: '0x8'
		hex:     '617a'
		length:  2
		context: ServiceMemoryMatchContext{ label: 'East, side' }
	}
	second := ServiceMemoryBytes{ address: '0x9', hex: '617a', length: 2 }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.result = ServiceMemorySearch{ matches: [first, second] }
	assert app.handle_memory_search_event('memory-search-filter-options')
	assert app.handle_memory_search_event('memory-search-filter-terms:all')
	app.edit_memory_match_filter('"East, side", 61 7a')
	assert app.memory_search.visible_matches() == [first]
	assert app.handle_memory_search_event('memory-search-filter-terms:any')
	assert app.memory_search.visible_matches() == [first, second]
	app.edit_memory_match_filter('"East, side')
	assert app.memory_search.table.filter_error == 'Close the quoted filter term.'
	assert app.memory_search.visible_matches().len == 0
}

fn test_invalid_memory_result_regex_skips_replay_and_recovers_with_valid_pattern() {
	first := ServiceMemoryBytes{ address: '0x1000', hex: '6161', length: 2 }
	second := ServiceMemoryBytes{ address: '0x1200', hex: '617a', length: 2 }
	page := ServiceMemorySearch{ matches: [first], next: second.address }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.bulk_request = ServiceRequest{ pattern: '61 ??', op: 'search_memory' }
	app.memory_search.result = page
	assert app.handle_memory_search_event('memory-search-filter-options')
	assert app.handle_memory_search_event('memory-search-filter-mode:regex')
	app.edit_memory_match_filter('(')
	assert !app.memory_search.busy && app.memory_search.table.filter_error.contains('Filter expression')
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .not_ready
	app.edit_memory_match_filter('(?<=61 )(7A|62)$')
	assert app.requests.try_pop(mut request) == .success
	app.receive_memory_search(Update{ memory_search: page })
	assert app.requests.try_pop(mut request) == .success
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [second] } })
	assert app.memory_search.table.filter_error == ''
	assert app.memory_search.visible_matches() == [second]
	assert app.handle_memory_search_event('memory-search-filter-case')
	assert app.memory_search.visible_matches().len == 0
	assert app.handle_memory_search_event('memory-search-clear-filter')
	assert app.memory_search.visible_matches() == [first]
}
