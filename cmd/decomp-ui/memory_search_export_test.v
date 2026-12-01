module main

import os
import rand

fn test_memory_result_export_quotes_cells_and_retains_available_bytes() {
	hit := ServiceMemoryBytes{
		address: 'file:0x42'
		hex:     '61000a'
		length:  4
		context: ServiceMemoryMatchContext{ label: 'résumé, "quoted"', unit: 'line 1\nline 2' }
	}
	csv := memory_result_records([hit], [.label, .bytes, .address, .unit], `,`, true) or { panic(err) }
	assert csv == 'Label,Bytes,Address,Code unit\n"résumé, ""quoted""",61 00 0a …,file:0x42,"line 1\nline 2"\n'
	tsv := memory_result_records([hit], [.bytes, .address], `\t`, false) or { panic(err) }
	assert tsv == '61 00 0a …\tfile:0x42\n'
}

fn test_memory_result_export_reads_all_pages_without_changing_the_displayed_page() {
	dir := os.join_path(os.temp_dir(), 'decomp-export-test-${rand.uuid_v4()}')
	os.mkdir(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	path := os.join_path(dir, 'matches.csv')
	first := ServiceMemoryBytes{ address: '0x1000', length: 1, hex: '61' }
	later := ServiceMemoryBytes{ address: '0x1200', length: 1, hex: '62' }
	page := ServiceMemorySearch{ matches: [first], next: later.address }
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.columns.hidden = [.value, .label, .unit]
	app.memory_search.bulk_request = ServiceRequest{ pattern: '?', op: 'search_memory' }
	app.memory_search.result = page
	app.start_memory_result_csv(path)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.resume == ''
	assert !os.exists(path)
	app.receive_memory_search(Update{ memory_search: page })
	assert app.requests.try_pop(mut request) == .success
	assert request.resume == later.address
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [later] } })
	assert os.read_file(path) or { panic(err) } == 'Address,Bytes\n0x1000,61\n0x1200,62\n'
	assert !app.memory_search.table.active()
	assert app.memory_search.result == page

	assert app.handle_memory_search_event('memory-search-select:0x1000')
	app.start_memory_result_csv(path)
	assert os.read_file(path) or { panic(err) } == 'Address,Bytes\n0x1000,61\n'
	assert app.requests.try_pop(mut request) == .not_ready
}

fn test_cancel_memory_export_leaves_previous_file_intact() {
	path := os.join_path(os.temp_dir(), 'decomp-cancel-export-${rand.uuid_v4()}.csv')
	os.write_file(path, 'previous\n') or { panic(err) }
	defer { os.rm(path) or {} }
	page := ServiceMemorySearch{
		matches: [ServiceMemoryBytes{ address: '0x1000', hex: '61', length: 1 }]
		next:    '0x1200'
	}
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.bulk_request = ServiceRequest{ pattern: '61', op: 'search_memory' }
	app.memory_search.result = page
	app.start_memory_result_csv(path)
	assert app.handle_memory_search_event('memory-search-cancel-table-load')
	app.receive_memory_search(Update{ memory_search: page })
	assert !app.memory_search.busy
	assert os.read_file(path) or { panic(err) } == 'previous\n'
}
