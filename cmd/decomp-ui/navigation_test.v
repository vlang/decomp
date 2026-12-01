module main

fn test_history_restores_symbols_memory_and_data_and_branches_after_back() {
	row := WorkbenchSymbol{ name: 'counter', kind: 'object', address: '0x5008', mapped: true }
	mut app := Workbench{
		format:         'elf'
		page:           .symbols
		functions:      [Function{ address: '0x4010', name: 'main' }]
		selected:       0
		symbol_browser: SymbolBrowser{ loaded: true, rows: [row], selected: 0 }
		memory:         MemoryView{
			map_ready: true
			ranges:    [MemoryRange{ start: 0x5000, end: 0x5010, permissions: 'rw-' }]
			region:    0
			page:      MemoryPage{ start: 0x5000, length: 16 }
			bytes:     []u8{len: 16}
		}
	}
	assert app.handle_workbench_event('symbols-open')
	assert app.page == .memory && app.memory.selection == 0x5008
	assert app.handle_workbench_event('memory-annotate-data')
	assert app.page == .annotations && app.annotation_target().address == '0x5008'
	app.navigate_history(false)
	assert app.page == .memory && app.memory.selection == 0x5008
	app.navigate_history(false)
	assert app.page == .symbols && app.symbol_browser.selected == 0
	app.navigate_history(true)
	assert app.page == .memory && app.memory.selection == 0x5008
	app.navigate_history(true)
	assert app.page == .annotations && app.annotation_target().data
	assert app.annotation_target().address == '0x5008'
	app.navigate_history(false)
	assert app.can_navigate(true)
	assert app.handle_workbench_event('workspace-code')
	assert app.page == .code && !app.can_navigate(true)
}

fn test_history_restores_reference_query_and_reselects_source_after_reply() {
	site := ReferenceSite{ address: '0x4013', function_address: '0x4010', target_address: '0x5008', kind: 'data-read' }
	mut app := Workbench{
		format:     'elf'
		page:       .references
		references: ReferencesView{
			address:           '0x4010'
			applied_address:   '0x4010'
			direction:         .from
			applied_direction: .from
			loaded:            true
			rows:              [site]
			selected:          0
		}
	}
	assert app.handle_workbench_event('reference-pivot')
	assert !app.can_navigate(false)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.address == '0x5008' && request.scope == 'to'
	app.receive_reference_sites(Update{ references: ServiceReferences{ references: [site], total: 1 } })
	app.navigate_history(false)
	assert app.requests.try_pop(mut request) == .success
	assert request.address == '0x4010' && request.scope == 'from'
	assert app.references.selected == -1
	app.receive_reference_sites(Update{ references: ServiceReferences{ references: [site], total: 1 } })
	assert app.references.selected == 0
	assert app.navigation_point().address == '0x4010'
}

fn test_history_restores_linked_instruction_and_bounds_the_saved_points() {
	mut app := Workbench{
		format:     'elf'
		page:       .references
		functions:  [Function{ address: '0x4010', name: 'main' }]
		selected:   0
		references: ReferencesView{
			address:         '0x5008'
			applied_address: '0x5008'
			loaded:          true
			rows:            [ReferenceSite{ address: '0x4013', function_address: '0x4010' }]
			selected:        0
		}
	}
	assert app.handle_workbench_event('reference-open-source')
	assert app.page == .code && app.listing_site == '0x4013'
	app.navigate_history(false)
	assert app.page == .references
	app.navigate_history(true)
	assert app.page == .code && app.listing_site == '0x4013' && app.reveal_listing_site
	mut history := NavigationHistory{}
	point := NavigationPoint{ address: '0x10' }
	history.record(point, point)
	assert history.back.len == 0
	for index in 0 .. navigation_limit + 5 {
		history.record(NavigationPoint{ address: index.str() }, point)
	}
	assert history.back.len == navigation_limit
	assert history.back[0].address == '5'
}

fn test_history_reselects_the_comment_subject_at_a_shared_address() {
	rows := [
		ProgramTextHit{ address: '0x4010', function_address: '0x4010', kind: 'function-comment', text: 'review function' },
		ProgramTextHit{ address: '0x4010', function_address: '0x4010', kind: 'instruction-comment', text: 'review instruction' },
	]
	mut app := Workbench{
		format:    'elf'
		page:      .comments
		functions: [Function{ address: '0x4010', name: 'main' }]
		selected:  0
		comments:  CommentsView{
			applied_query: 'review'
			result:        ServiceProgramText{ matches: rows, total: rows.len }
			selected:      1
			loaded:        true
		}
	}
	assert app.handle_workbench_event('comments-open')
	assert app.page == .code && app.listing_site == '0x4010'
	app.comments = CommentsView{}
	app.navigate_history(false)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'comments_page' && request.grep == 'review'
	app.receive_comments(Update{ program_text: ServiceProgramText{ matches: rows, total: rows.len } })
	assert app.comments.selected == 1
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'line_annotations' && request.address == '0x4010'
	assert request.scope == 'comments'
}
