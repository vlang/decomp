module main

fn test_incoming_query_uses_current_function_and_keeps_reference_sites_distinct() {
	mut app := Workbench{
		format:    'elf'
		functions: [Function{ address: '0x401000' }]
		selected:  0
	}
	assert app.handle_reference_event('workspace-references')
	assert app.page == .references
	mut query := ServiceRequest{}
	assert app.requests.try_pop(mut query) == .success
	assert query.op == 'references'
	assert query.scope == 'to'
	assert query.address == '0x401000'
	assert query.cursor == 0
	app.receive_reference_sites(Update{
		kind:       .reference_sites
		references: ServiceReferences{
			total:      2
			references: [
				ReferenceSite{ address: '0x401008', target_address: '0x401000', function_address: '0x401000' },
				ReferenceSite{ address: '0x40100c', target_address: '0x401000', function_address: '0x401000' },
			]
		}
	})
	assert app.references.rows.len == 2
	assert app.handle_reference_event('reference-row:1')
	assert app.handle_reference_event('reference-open-source')
	assert app.page == .code
	assert app.listing_site == '0x40100c'
	assert app.reveal_listing_site
	assert app.handle_reference_event('references-selection')
	assert app.references.rows.len == 0
	assert app.requests.try_pop(mut query) == .success
	assert query.address == '0x40100c'
}

fn test_reference_navigation_selects_a_complete_instruction_line() {
	text := '; entrée\nblock 0x10 .. 0x101:\n  0x100  c3 ret\n  0x10  c3 ret\n  -> 0x10 (branch)'
	line, selection := listing_reference_range(text, '0x10') or { panic('missing exact address') }
	assert line == 3
	assert text.runes()[selection.anchor..selection.caret].string() == '0x10  c3 ret'
	assert listing_reference_range('  -> 0x10 (branch)', '0x10') == none
}
