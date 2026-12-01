module main

fn test_string_browser_loads_long_details_and_follows_the_same_address() {
	mut app := Workbench{ format: 'elf' }
	assert app.handle_string_event('workspace-strings')
	assert app.page == .strings
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'strings_page' && request.limit == recovered_strings_page_size
	assert request.encoding == ''
	app.receive_strings_page(Update{
		string_results: ServiceStrings{
			total:   2
			strings: [
				RecoveredString{ address: '0x400000', kind: 'utf8', value: 'First' },
				RecoveredString{ address: '0x400020', kind: 'utf16', value: 'Short', truncated: true },
			]
		}
	})
	assert app.string_browser.details.address == '0x400000'
	assert app.handle_string_event('string-row:1')
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'string_details' && request.address == '0x400020' && request.encoding == 'utf16'
	assert app.string_browser.details.preview_text() == 'Short…'
	app.receive_string_details(Update{
		string_row: RecoveredString{ address: '0x400020', kind: 'utf16', value: 'Full\ntext' }
	})
	assert app.string_browser.details.value == 'Full\ntext'
	assert app.string_browser.details.preview_text() == 'Full\\ntext'
	assert app.handle_string_event('strings-find-references')
	assert app.page == .references
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'references' && request.address == '0x400020'
	assert app.handle_string_event('strings-open-memory')
	assert app.page == .memory
	assert app.memory.wanted? == 0x400020
}

fn test_string_browser_pages_only_the_applied_query() {
	mut app := Workbench{ format: 'elf' }
	app.string_browser.query = 'status'
	assert app.handle_string_event('strings-utf16')
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.grep == 'status' && request.encoding == 'utf16'
	app.receive_strings_page(Update{ string_results: ServiceStrings{ total: 450 } })
	assert app.handle_string_event('strings-next')
	assert app.requests.try_pop(mut request) == .success
	assert request.cursor == 200 && request.grep == 'status'
	app.receive_strings_page(Update{ cursor: 200, string_results: ServiceStrings{ total: 450 } })
	app.string_browser.query = 'other'
	assert app.handle_string_event('strings-next')
	assert app.requests.try_pop(mut request) != .success
	assert app.handle_string_event('strings-referenced')
	assert app.requests.try_pop(mut request) == .success
	assert request.cursor == 0 && request.referenced_only && request.grep == 'other'
}
