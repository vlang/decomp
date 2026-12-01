module main

fn test_resolved_code_jump_records_history_and_preserves_exact_instruction() {
	mut app := Workbench{
		format:    'elf'
		page:      .code
		functions: [Function{ address: '0x401000', name: 'main' }]
		selected:  0
		go_to:     GoToView{ open: true, query: '0x401005' }
	}
	app.submit_go_to()
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'go_to' && request.name == '0x401005'
	app.receive_go_to(Update{
		query:        request.name
		jump_results: JumpResults{
			total:   1
			matches: [JumpLocation{ address: '0x401005', function_address: '0x401000' }]
		}
	})
	assert !app.go_to.open && app.listing_site == '0x401005' && app.reveal_listing_site
	assert app.history.back.len == 1
	assert app.go_to_recent == [GoToQuery{ text: '0x401005' }]
	app.navigate_history(false)
	assert app.listing_site == '0x401000'
}

fn test_edited_or_dismissed_queries_ignore_old_results() {
	mut app := Workbench{ format: 'elf', page: .symbols, go_to: GoToView{ open: true, query: 'old' } }
	app.submit_go_to()
	app.edit_go_to('new')
	app.receive_go_to(Update{
		query:        'old'
		jump_results: JumpResults{
			total:   1
			matches: [JumpLocation{ address: '0x5000' }]
		}
	})
	assert app.go_to.open && !app.go_to.pending && app.page == .symbols
	assert app.history.back.len == 0
	app.submit_go_to()
	app.close_go_to()
	app.receive_go_to(Update{ query: 'new', err: 'No mapped symbol' })
	assert !app.go_to.open && !app.go_to.pending && app.go_to.note == ''
	assert app.go_to_recent.len == 0
}

fn test_ambiguous_match_requires_selection_before_location_changes() {
	mut app := Workbench{ format: 'elf', page: .symbols, go_to: GoToView{ open: true, query: 'entry', submitted: 'entry', pending: true } }
	app.receive_go_to(Update{
		query:        'entry'
		jump_results: JumpResults{
			total:   2
			matches: [JumpLocation{ address: '0x5000' }, JumpLocation{ address: '0x6000' }]
		}
	})
	assert app.page == .symbols && app.go_to.open && app.history.back.len == 0
	assert app.handle_workbench_event('go-to-match:1')
	assert app.page == .memory && app.history.back.len == 1
	assert app.navigation_point().address == '0x6000'
	assert app.go_to_recent == [GoToQuery{ text: 'entry' }]
}

fn test_recalled_relative_query_restores_case_setting_and_uses_new_origin() {
	mut app := Workbench{
		go_to:        GoToView{
			open:        true
			show_recent: true
			origin:      NavigationPoint{ address: '0x601000' }
		}
		go_to_recent: [GoToQuery{ text: '+20', ignore_case: true, dynamic_labels: true }]
	}
	assert app.handle_go_to_event('go-to-recent:0')
	assert app.go_to.query == '+20' && app.go_to.ignore_case && app.go_to.dynamic_labels
	assert !app.go_to.show_recent
	app.submit_go_to()
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.address == '0x601000' && request.name == '+20' && request.ignore_case
	assert request.dynamic_labels
}
