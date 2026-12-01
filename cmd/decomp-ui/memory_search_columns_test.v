module main

import os
import rand

fn test_memory_search_column_changes_survive_a_new_workbench() {
	dir := os.join_path(os.temp_dir(), 'decomp-columns-test-${rand.uuid_v4()}')
	defer { os.rmdir_all(dir) or {} }
	mut app := Workbench{ page: .memory_search, format: 'ELF', preference_dir: dir }
	app.memory_search.result = ServiceMemorySearch{
		matches: [ServiceMemoryBytes{
			address: '0x1000'
			context: ServiceMemoryMatchContext{ label: 'Lookup' }
		}]
	}
	assert app.handle_memory_search_event('memory-search-columns')
	assert app.handle_memory_search_event('memory-search-column-toggle:label')
	assert app.handle_memory_search_event('memory-search-column-earlier:bytes')
	assert app.memory_search.columns.visible() == [MemorySearchColumn.bytes, .address, .value,
		.unit]
	app.edit_memory_match_filter('lookup')
	assert app.memory_search.visible_matches().len == 1
	mut next := Workbench{ preference_dir: dir }
	next.load_memory_search_columns()
	assert next.memory_search.columns.order == app.memory_search.columns.order
	assert next.memory_search.columns.hidden == [MemorySearchColumn.label]
	assert !next.memory_search.show_columns

	for name in ['address', 'value', 'unit', 'bytes'] {
		assert app.handle_memory_search_event('memory-search-column-toggle:${name}')
	}
	assert app.memory_search.columns.visible() == [MemorySearchColumn.bytes]
	assert app.handle_memory_search_event('memory-search-reset-columns')
	assert app.memory_search.columns.visible() == memory_search_column_order
	next.load_memory_search_columns()
	assert next.memory_search.columns.visible() == memory_search_column_order
}

fn test_memory_search_column_layout_wraps_in_configured_order() {
	columns := [MemorySearchColumn.unit, .label, .address]
	wide := memory_search_column_frames(columns, 620)
	assert wide.map(it.column) == columns
	assert wide.all(it.frame.y == 0)
	narrow := memory_search_column_frames(columns, 235)
	assert narrow.map(it.column) == columns
	assert narrow.map(it.frame.y) == [0.0, 0.0, 25.0]
	assert narrow.all(it.frame.x >= 0 && it.frame.x + it.frame.width <= 235)
}
