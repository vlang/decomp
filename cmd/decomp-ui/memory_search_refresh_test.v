module main

fn test_memory_refresh_loads_all_matches_and_preserves_the_table_until_success() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	first := ServiceMemoryBytes{ address: '0x1000', hex: 'ff', length: 1 }
	later := ServiceMemoryBytes{ address: '0x2000', hex: 'ff', length: 1 }
	page := ServiceMemorySearch{ matches: [first], next: later.address }
	app.memory_search.bulk_request = ServiceRequest{ op: 'search_memory', pattern: 'ff' }
	app.memory_search.result = page
	assert app.handle_workbench_event('memory-search-select:0x1000')
	assert app.handle_workbench_event('memory-search-refresh')
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success && request.pattern == 'ff'
	app.receive_memory_search(Update{ memory_search: page })
	assert app.requests.try_pop(mut request) == .success && request.resume == '0x2000'
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [later] } })
	assert app.requests.try_pop(mut request) == .success && request.op == 'refresh_memory'
	assert request.scan_mode == .refresh && request.refresh_rows == [first, later]
	assert app.memory_search.visible_matches() == [first] && app.memory_search.selected_matches.len == 1
	app.receive_memory_refresh(Update{ err: 'File read failed' })
	assert !app.memory_search.busy && app.memory_search.visible_matches() == [first]
	assert app.handle_workbench_event('memory-search-refresh')
	assert app.requests.try_pop(mut request) == .success && request.refresh_rows == [
		first,
		later,
	]
	updated := ServiceMemoryBytes{ ...later, hex: '01', refreshed: true, changed: true, previous_hex: 'ff' }
	app.receive_memory_refresh(Update{
		memory_search: ServiceMemorySearch{
			matches: [
				first,
				updated,
			]
		}
	})
	assert app.memory_search.visible_matches() == [first, updated]
	assert app.memory_search.checked_matches() == [first]
	assert app.memory_search.can_combine()
	assert app.handle_workbench_event('memory-search-scan-increased')
	assert app.handle_workbench_event('memory-search-scan')
	assert app.requests.try_pop(mut request) == .success && request.scan_mode == .increased
	assert request.refresh_rows == [first, updated] && request.refresh_rows[1].refresh_spec().refreshed
	app.receive_memory_refresh(Update{ memory_search: ServiceMemorySearch{ matches: [updated] } })
	assert app.memory_search.visible_matches() == [updated] && app.memory_search.selected_matches.len == 0
}

fn test_memory_comparison_keeps_the_current_search_and_exports_both_locations() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	first := ServiceMemoryBytes{ address: '0x1000', hex: '42', length: 1 }
	app.memory_search.result = ServiceMemorySearch{ matches: [first] }
	assert app.handle_workbench_event('memory-search-select:0x1000')
	app.request_memory_read(.increased, '/target')
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success && request.refresh_target == '/target'
	assert request.scan_mode == .increased && request.refresh_rows == [first]
	rebased := ServiceMemoryBytes{ ...first, target_address: '0x5000', hex: '43', previous_hex: '42', changed: true }
	app.receive_memory_refresh(Update{
		memory_comparison: MemoryComparisonView{ target: request.refresh_target, rows: [rebased] }
	})
	assert app.memory_search.visible_matches() == [first]
	assert app.memory_search.checked_matches() == [first]
	assert app.handle_workbench_event('memory-search-compare-row:0')
	assert app.memory_search.comparison.selected == 0
	data := memory_comparison_records(app.memory_search.comparison.rows) or { panic(err) }
	assert data == 'Source address,Source bytes,Target address,Target bytes\n0x1000,42,0x5000,43\n'
	assert app.handle_workbench_event('memory-search-compare-back')
	assert app.memory_search.comparison.target == '' && app.memory_search.checked_matches() == [first]
}
