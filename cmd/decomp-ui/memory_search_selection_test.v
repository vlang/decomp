module main

import os
import rand

fn test_disabling_automatic_memory_selection_survives_relaunch() {
	dir := os.join_path(os.temp_dir(), 'decomp-search-selection-${rand.uuid_v4()}')
	defer { os.rmdir_all(dir) or {} }
	mut first := Workbench{ format: 'ELF', page: .memory_search, preference_dir: dir }
	assert first.memory_search.auto_selection
	assert first.handle_memory_search_event('memory-search-auto-selection')
	assert !first.memory_search.auto_selection

	ranges := [MemorySelection{ start: 0x4020, end: 0x4026 },
		MemorySelection{ start: 0x50, end: 0x54, file: true }]
	mut next := Workbench{
		format:         'ELF'
		page:           .memory
		preference_dir: dir
		memory:         MemoryView{ match_selection: ranges }
	}
	next.load_memory_search_auto_selection()
	assert !next.memory_search.auto_selection
	assert next.handle_memory_search_event('workspace-memory-search')
	assert next.memory_search.selection_scope.len == 0
	next.page = .memory
	assert next.handle_memory_event('memory-search-selection')
	request := next.memory_search.search_request()
	assert request.selection_ranges == ranges && request.regions == ['loaded', 'file']
	assert next.handle_memory_search_event('memory-search-selection-only')
	assert next.handle_memory_search_event('memory-search-auto-selection')
	assert next.memory_search.auto_selection && next.memory_search.selection_scope == ranges
	first.load_memory_search_auto_selection()
	assert first.memory_search.auto_selection
}

fn test_select_all_replays_applied_search_and_keeps_filtered_selection_consistent() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.pattern = '61 ??'
	app.memory_search.match_limit = '103'
	app.request_memory_search(.first)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	rows := []ServiceMemoryBytes{len: 103, init: ServiceMemoryBytes{
		address: '0x${0x1000 + index:x}'
		hex:     '6161'
		length:  2
	}}
	first := rows[..100]
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: first, next: '0x1064' } })
	assert app.handle_memory_search_event('memory-search-select:0x1000')
	assert app.handle_memory_search_event('memory-search-remove-selected')
	app.memory_search.pattern = 'ff'
	assert app.handle_memory_search_event('memory-search-check-all-matches')
	assert app.memory_search.table.select_pending && app.memory_search.busy
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '61 ??' && request.limit == 103 && request.stop_at_limit
	assert app.handle_memory_search_event('memory-search-cancel-table-load')
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: first, next: '0x1064' } })
	assert !app.memory_search.busy && !app.memory_search.table.active()
	assert app.memory_search.visible_matches().len == 99 && app.memory_search.selected_matches.len == 0

	assert app.handle_memory_search_event('memory-search-check-all-matches')
	assert app.requests.try_pop(mut request) == .success
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: rows, limit_reached: true }
	})
	assert !app.memory_search.busy && app.memory_search.limit_reached
	assert app.memory_search.checked_matches().len == 102
	assert app.memory_search.checked_matches().first().address == '0x1001'
	assert app.memory_search.checked_matches().last().address == '0x1066'
	assert app.memory_search.selected_match_ranges() == [MemorySelection{ start: 0x1001, end: 0x1068 }]
	app.edit_memory_match_filter('0x1066')
	assert app.memory_search.selected_matches.len == 1
	app.edit_memory_match_filter('')
	assert app.memory_search.selected_matches.len == 1
	assert app.memory_search.visible_matches().len == 102
	assert app.handle_memory_search_event('memory-search-check-all-matches')
	assert app.memory_search.checked_matches().len == 102
	assert app.requests.try_pop(mut request) == .not_ready
}
