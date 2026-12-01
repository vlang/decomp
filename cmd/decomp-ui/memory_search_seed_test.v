module main

import os
import rand

fn test_selected_file_bytes_seed_a_hex_pattern_without_changing_manual_scope() {
	mut app := Workbench{
		format: 'ELF'
		page:   .memory
		memory: MemoryView{ match_selection: [MemorySelection{ start: 0x1ff, end: 0x202, file: true }] }
	}
	app.memory_search.auto_selection = false
	app.memory_search.encoding = .decimal
	app.memory_search.hex_byte_order = 'little'
	app.memory_search.hide_search = true
	app.open_memory_search()
	app.request_memory_search_seed()
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'bytes' && request.seed_pattern
	assert request.address == 'file:0x1ff' && request.length == 3
	response := Update{
		cursor:       request.cursor
		memory_bytes: ServiceMemoryBytes{ address: request.address, length: 3, hex: '0001ad' }
	}
	app.receive_memory_search_seed(response)
	assert app.memory_search.pattern == '00 01 ad'
	assert app.memory_search.encoding == .hex && !app.memory_search.hide_search
	assert app.memory_search.selection_scope.len == 0
	assert app.memory_search.selected_byte_order() == 'little'
	assert app.memory_search.selection_seed == none
}

fn test_selection_pattern_reads_cannot_replace_edits_or_newer_selections() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.prepare_selection_seed([MemorySelection{ start: 0x4000, end: 0x4002 }])
	app.request_memory_search_seed()
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	old := Update{
		cursor:       request.cursor
		memory_bytes: ServiceMemoryBytes{ address: '0x4000', length: 2, hex: '1234' }
	}
	app.memory_search.prepare_selection_seed([MemorySelection{ start: 0x4005, end: 0x4006 }])
	app.request_memory_search_seed()
	assert app.requests.try_pop(mut request) == .success
	app.receive_memory_search_seed(old)
	assert app.memory_search.selection_seed?.revision == request.cursor
	app.memory_search.encoding = .ascii
	app.memory_search.clear_preview()
	app.receive_memory_search_seed(Update{
		cursor:       request.cursor
		memory_bytes: ServiceMemoryBytes{ address: '0x4005', length: 1, hex: '56' }
	})
	assert app.memory_search.pattern == '' && app.memory_search.encoding == .ascii
	assert app.memory_search.selection_seed == none
}

fn test_selection_pattern_length_draft_and_preference() {
	dir := os.join_path(os.temp_dir(), 'decomp-search-seed-${rand.uuid_v4()}')
	defer { os.rmdir_all(dir) or {} }
	mut app := Workbench{ format: 'ELF', page: .memory_search, preference_dir: dir }
	mut view := &app.memory_search
	view.prepare_selection_seed([MemorySelection{ start: 100, end: 110 }])
	assert view.selection_seed == none
	view.prepare_selection_seed([MemorySelection{ start: 100, end: 102 },
		MemorySelection{ start: 105, end: 107 }])
	assert view.selection_seed == none
	view.pattern = 'be ef'
	view.prepare_selection_seed([MemorySelection{ start: 100, end: 109 }])
	assert view.selection_seed == none
	view.pattern = ''
	view.prepare_selection_seed([MemorySelection{ start: 100, end: 109 }])
	assert view.selection_seed?.page.length == 9
	assert app.handle_memory_search_event('memory-search-fill-from-selection')
	assert !view.seed_from_range && view.selection_seed == none
	mut new_app := Workbench{ preference_dir: dir }
	new_app.load_memory_search_selection_seed()
	assert !new_app.memory_search.seed_from_range
}
