module main

import ui2

fn test_memory_search_visibility_preserves_query_results_and_selection() {
	mut app := Workbench{
		format: 'ELF'
		page:   .memory_search
	}
	app.memory_search.pattern = '5a'
	app.memory_search.alignment = '16'
	app.memory_search.result = ServiceMemorySearch{
		matches: [ServiceMemoryBytes{ address: '0x402000', length: 1, hex: '5a' }]
		next:    '0x402010'
	}
	app.memory_search.selected_matches['0x402000'] = true
	app.memory_search.remember_search()
	full := app.memory_search_panel(ui2.rect(0, 0, 1000, 720)).children.last()
	assert full.children.any(it.id == memory_search_pattern_id)
	assert full.children.any(it.id == memory_search_alignment_id)

	assert app.handle_memory_search_event('memory-search-toggle-options')
	without_options := app.memory_search_panel(ui2.rect(0, 0, 1000, 720)).children.last()
	assert without_options.children.any(it.id == memory_search_pattern_id)
	assert !without_options.children.any(it.id == memory_search_alignment_id)
	assert app.handle_memory_search_event('memory-search-toggle-search')
	compact := app.memory_search_panel(ui2.rect(0, 0, 1000, 720)).children.last()
	assert !compact.children.any(it.id == memory_search_pattern_id)
	assert compact.children.any(it.id == 'memory-search-next' && it.enabled)
	assert compact.children.any(it.id == 'memory-search-remove-selected' && it.enabled)
	assert app.memory_search.alignment == '16'
	assert app.memory_search.result.next == '0x402010'

	assert app.handle_memory_search_event('memory-search-toggle-options')
	options_only := app.memory_search_panel(ui2.rect(0, 0, 1000, 720)).children.last()
	assert options_only.children.any(it.id == memory_search_alignment_id)
	assert !options_only.children.any(it.id == memory_search_pattern_id)
	assert app.handle_memory_search_event('memory-search-recent')
	assert app.memory_search.recall_search(0)
	assert !app.memory_search.hide_search
	assert app.memory_search.pattern == '5a' && app.memory_search.alignment == '16'
}

fn test_memory_pattern_preview_coalesces_edits_and_ignores_superseded_responses() {
	mut app := Workbench{ format: 'ELF' }
	app.memory_search.pattern = '1234'
	app.memory_search.clear_preview()
	app.request_memory_pattern_preview()
	mut original := ServiceRequest{}
	assert app.requests.try_pop(mut original) == .success
	assert original.op == 'preview_memory_pattern'
	assert original.pattern == '1234'

	app.memory_search.pattern = 'A.'
	app.memory_search.clear_preview()
	app.request_memory_pattern_preview()
	mut latest := ServiceRequest{}
	assert app.requests.try_pop(mut latest) == .not_ready

	app.memory_search.receive_pattern_preview(Update{
		cursor: original.cursor
		err:    'An error from the previous pattern'
	})
	assert app.memory_search.preview_error == ''
	assert app.memory_search.preview.bytes == ''
	app.request_memory_pattern_preview()
	assert app.requests.try_pop(mut latest) == .success
	assert latest.pattern == 'A.'
	app.memory_search.receive_pattern_preview(Update{
		cursor:         latest.cursor
		memory_pattern: ServiceMemoryPattern{ bytes: 'a0', mask: 'f0' }
	})
	assert app.memory_search.preview.bytes == 'a0'
	assert app.memory_search.preview.mask == 'f0'
	app.request_memory_pattern_preview()
	assert app.requests.try_pop(mut latest) == .not_ready
}

fn test_recent_memory_searches_keep_distinct_settings_and_reload_the_query() {
	mut view := MemorySearchView{
		MemorySearchQuery: MemorySearchQuery{
			pattern:        '1234'
			start:          '0x1000'
			end:            '0x2000'
			alignment:      '2'
			hex_byte_order: 'little'
		}
	}
	view.remember_search()
	view.hex_byte_order = 'big'
	view.remember_search()
	assert view.recent.len == 2
	view.ignore_case = true // Irrelevant to Hex.
	view.remember_search()
	assert view.recent.len == 2
	for n in 0 .. memory_search_recent_limit - 2 {
		view.pattern = '${n:02x}'
		view.remember_search()
	}
	assert view.recent.len == memory_search_recent_limit
	view.show_recent = true
	view.result = ServiceMemorySearch{ matches: [ServiceMemoryBytes{ address: '0x9999' }] }
	view.previous = ['0x9999']
	view.preview = ServiceMemoryPattern{ bytes: 'ffff' }
	assert !view.recall_search(view.recent.len)
	assert view.recall_search(view.recent.len - 1)
	assert view.pattern == '1234'
	assert view.start == '0x1000'
	assert view.end == '0x2000'
	assert view.alignment == '2'
	assert view.hex_byte_order == 'little'
	assert view.preview.bytes == ''
	assert view.preview_revision == 1
	assert !view.show_recent
	assert view.result.matches.len == 1
	assert view.previous == ['0x9999']
	view.remember_search()
	assert view.recent.first().hex_byte_order == 'little'
	view.pattern = '5678'
	view.remember_search()
	assert view.recent.len == memory_search_recent_limit
	assert view.recent.last().pattern != '1234'
}

fn test_memory_search_history_records_successful_first_pages() {
	mut app := Workbench{ format: 'ELF' }
	app.memory_search.pattern = '12g'
	app.request_memory_search(.first)
	app.receive_memory_search(Update{ err: 'Invalid hex pattern' })
	assert app.memory_search.recent.len == 0

	app.memory_search.pattern = '1234'
	app.request_memory_search(.first)
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ next: '0x1000' } })
	assert app.memory_search.recent.len == 1
	assert app.memory_search.recent[0].pattern == '1234'
	app.request_memory_search(.next)
	app.receive_memory_search(Update{})
	assert app.memory_search.recent.len == 1
}

fn test_removing_memory_matches_preserves_pages_and_resets_on_new_search() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	page := ServiceMemorySearch{
		matches: [ServiceMemoryBytes{ address: '0x1000' }, ServiceMemoryBytes{ address: '0x1001' }]
		next:    '0x1002'
	}
	app.memory_search.pattern = '90'
	app.memory_search.result = page
	app.memory_search.add_find_match(page.matches[0])
	assert app.memory_search.visible_matches().map(it.address) == ['0x1000', '0x1001']
	assert app.handle_memory_search_event('memory-search-select-all')
	assert app.memory_search.selected_matches.len == 2
	assert app.handle_memory_search_event('memory-search-select:0x1001')
	assert app.handle_memory_search_event('memory-search-remove-selected')
	assert app.memory_search.visible_matches().map(it.address) == ['0x1001']
	assert app.memory_search.find_highlight == ''
	assert app.memory_search.result.next == '0x1002'

	assert app.handle_memory_search_event('memory-search-select:0x1000')
	assert app.memory_search.selected_matches.len == 0
	assert app.handle_memory_search_event('memory-search-select:0x1001')
	app.request_memory_search(.next)
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: [ServiceMemoryBytes{ address: '0x1002' }] }
	})
	assert app.memory_search.selected_matches.len == 0
	assert app.handle_memory_search_event('memory-search-select-all')
	assert app.handle_memory_search_event('memory-search-remove-selected')
	assert app.memory_search.visible_matches().len == 0
	assert app.memory_search.previous.len == 1
	app.request_memory_search(.previous)
	app.receive_memory_search(Update{ memory_search: page })
	assert app.memory_search.visible_matches().map(it.address) == ['0x1001']

	app.memory_search.find_from = '0x0fff'
	app.request_memory_search(.find_next)
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: [page.matches[0]] }
	})
	assert app.memory_search.visible_matches().map(it.address) == ['0x1000', '0x1001']
	assert app.memory_search.removed_matches.len == 1
	app.request_memory_search(.first)
	app.receive_memory_search(Update{ memory_search: page })
	assert app.memory_search.removed_matches.len == 0
	assert app.memory_search.find_order.len == 0
	assert app.memory_search.find_highlight == ''
}

fn test_directional_memory_search_accumulates_unique_rows_across_pages_and_origins() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.pattern = '90'
	app.memory_search.find_from = '0x0fff'
	first := ServiceMemoryBytes{ address: '0x1000', length: 1 }
	second := ServiceMemoryBytes{ address: '0x1002', length: 1 }
	app.memory_search.result = ServiceMemorySearch{ matches: [first], next: second.address }

	for hit in [first, second] {
		app.request_memory_search(.find_next)
		app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [hit] } })
		assert app.handle_memory_search_event('memory-search-select:${hit.address}')
	}
	assert app.memory_search.visible_matches().map(it.address) == [second.address, first.address]
	assert app.memory_search.selected_matches.len == 2
	app.memory_search.set_find_origin('0x1008')
	assert app.memory_search.selected_matches.len == 2
	assert app.memory_search.find_highlight == ''
	assert app.memory_search.visible_matches().len == 2

	app.request_memory_search(.next)
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [second] } })
	assert app.memory_search.visible_matches().map(it.address) == [second.address, first.address]
	app.request_memory_search(.find_previous)
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [first] } })
	assert app.memory_search.visible_matches().map(it.address) == [first.address, second.address]
	assert app.memory_search.find_from == first.address
	assert app.memory_search.find_highlight == first.address

	assert app.handle_memory_search_event('memory-search-hit:${second.address}')
	assert app.page == .memory && app.memory.wanted? == 0x1002
}

fn test_selection_only_retains_manual_bounds_and_saves_the_selected_range() {
	mut app := Workbench{
		format: 'ELF'
		page:   .memory
		memory: MemoryView{
			ranges:           [MemoryRange{ start: 0x4000, end: 0x4010 }]
			region:           0
			selection:        0x4009
			selection_anchor: u64(0x4002)
		}
	}
	app.memory_search.pattern = '90'
	app.memory_search.start = '0x4000'
	app.memory_search.end = '0x4010'
	assert app.handle_memory_event('memory-search-selection')
	assert app.page == .memory_search
	app.request_memory_search(.first)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.address == '0x4002' && request.end == '0x400a'
	app.receive_memory_search(Update{})
	assert app.handle_memory_search_event('memory-search-selection-only')
	assert app.memory_search.selection_scope.len == 0
	manual := app.memory_search.search_request()
	assert manual.address == '0x4000' && manual.end == '0x4010'
	app.memory.selection_anchor = none
	app.memory_search.show_recent = true
	assert app.memory_search.recall_search(0)
	recalled := app.memory_search.search_request()
	assert recalled.address == '0x4002' && recalled.end == '0x400a'
}

fn test_make_selection_preserves_gaps_and_restores_the_memory_view() {
	mut app := Workbench{
		format: 'ELF'
		page:   .memory_search
	}
	app.memory_search.result = ServiceMemorySearch{
		matches: [ServiceMemoryBytes{ address: '0x4020', length: 4 },
			ServiceMemoryBytes{ address: '0x4022', length: 4 },
			ServiceMemoryBytes{ address: '0x4028', length: 4 },
			ServiceMemoryBytes{ address: '0x5000', length: 4 }]
	}
	assert app.handle_memory_search_event('memory-search-select-all')
	assert app.handle_memory_search_event('memory-search-select:0x4028')
	assert app.handle_memory_search_event('memory-search-make-selection')
	ranges := [MemorySelection{ start: 0x4020, end: 0x4026 },
		MemorySelection{ start: 0x5000, end: 0x5004 }]
	assert app.page == .memory && app.memory.wanted? == 0x4020
	assert app.memory.selected_ranges() == ranges
	point := app.navigation_point()
	app.open_memory_at('0x4010')
	assert app.memory.selected_ranges().len == 0
	app.restore_navigation(point)
	assert app.memory.selected_ranges() == ranges

	assert app.handle_memory_event('memory-search-selection')
	assert app.page == .memory_search
	request := app.memory_search.search_request()
	assert request.address == '' && request.end == '' && request.selection_ranges == ranges
}

fn test_memory_search_automatically_scopes_new_memory_selections() {
	mut app := Workbench{
		format: 'ELF'
		page:   .memory
		memory: MemoryView{
			file:             true
			ranges:           [MemoryRange{ start: 0x20, end: 0x80 }]
			region:           0
			selection:        0x26
			selection_anchor: u64(0x22)
		}
	}
	app.memory_search.start = '0x4000'
	app.memory_search.end = '0x4100'
	assert app.handle_memory_search_event('workspace-memory-search')
	selected := app.memory_search.search_request()
	assert selected.address == 'file:0x22' && selected.end == 'file:0x27'
	assert selected.regions == ['file']
	assert app.memory_search.find_from == 'file:0x26'

	assert app.handle_memory_search_event('memory-search-selection-only')
	manual := app.memory_search.search_request()
	assert manual.address == '0x4000' && manual.end == '0x4100'
	assert manual.regions.len == 0
	app.page = .memory
	app.open_memory_search()
	assert app.memory_search.search_request() == manual

	app.page = .memory
	app.memory.selection = 0x2a
	app.open_memory_search()
	assert app.memory_search.search_request().end == 'file:0x2b'
	app.page = .memory
	app.memory.selection_anchor = none
	app.open_memory_search()
	assert app.memory_search.search_request() == manual
}

fn test_repeat_memory_search_uses_applied_settings_and_drops_a_stale_reply() {
	mut app := Workbench{
		format: 'ELF'
		page:   .memory
		memory: MemoryView{ region: 0, selection: 0x402010 }
	}
	assert !app.request_memory_repeat(false)
	app.memory_search.recent = [MemorySearchQuery{
		pattern:        '1234'
		hex_byte_order: 'little'
		start:          '0x402000'
		end:            '0x402080'
		alignment:      '16'
		instructions:   false
		undefined_data: false
	}]
	app.memory_search.pattern = 'an unsent draft'
	assert app.request_memory_repeat(true)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'find_memory'
	assert request.origin == '0x402010'
	assert request.scope == 'backward'
	assert request.pattern == '1234'
	assert request.byte_order == 'little'
	assert request.address == '0x402000' && request.end == '0x402080' && request.alignment == 16
	assert request.code_types == ['defined']
	assert !request.find_in_listing

	app.memory.selection = 0x402020
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: [ServiceMemoryBytes{ address: '0x402000' }] }
	})
	assert app.memory.selection == 0x402020
	assert app.history.back.len == 0
	assert app.memory_search.repeat_origin == none
	assert app.memory_search.pattern == 'an unsent draft'
}

fn test_repeat_memory_search_records_a_jump_from_the_current_location() {
	mut app := Workbench{
		format:       'ELF'
		page:         .code
		listing_site: '0x401003'
		functions:    [Function{ address: '0x401000' }]
		selected:     0
	}
	app.memory_search.recent = [MemorySearchQuery{ pattern: '90' }]
	assert app.request_memory_repeat(false)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.find_in_listing && request.scope == 'forward'
	assert request.origin == '0x401003'
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: [ServiceMemoryBytes{ address: '0x401004' }] }
		jump_results:  JumpResults{ matches: [JumpLocation{ function_address: '0x401000', address: '0x401004' }] }
	})
	assert app.page == .code && app.listing_site == '0x401004'
	assert app.history.back.len == 1 && app.history.back[0].address == '0x401003'
	assert app.status == 'Found a memory match at 0x401004.'
}
