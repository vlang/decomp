module main

import os
import rand

fn test_memory_column_preset_survives_reopen_and_loads_as_a_draft() {
	dir := os.join_path(os.temp_dir(), 'decomp-column-presets-${rand.uuid_v4()}')
	defer { os.rmdir_all(dir) or {} }
	first := ServiceMemoryBytes{ address: '0x1000', length: 2, hex: '6120' }
	second := ServiceMemoryBytes{ address: '0x1100', length: 2, hex: '617a' }
	results := ServiceMemorySearch{ matches: [first, second] }
	mut app := Workbench{ format: 'ELF', page: .memory_search, preference_dir: dir }
	app.memory_search.result = results
	assert app.handle_memory_search_event('memory-search-rule-panel')
	assert app.handle_memory_search_event('memory-search-rule-preset-panel')
	app.memory_search.column_filter.draft = [
		MemoryColumnRule{
			id:      42
			column:  .bytes
			options: MemoryResultFilterOptions{ mode: .regex, case_sensitive: true }
			text:    '61 (?=7a)7a'
		},
	]
	app.memory_search.column_filter.presets.name = '  Résumé filter  '
	assert app.handle_memory_search_event('memory-search-rule-preset-save')
	assert app.memory_search.column_filter.presets.selected == 'Résumé filter'
	assert app.memory_search.visible_matches() == results.matches

	mut reopened := Workbench{ format: 'ELF', page: .memory_search, preference_dir: dir }
	reopened.memory_search.result = results
	assert reopened.handle_memory_search_event('memory-search-rule-panel')
	assert reopened.handle_memory_search_event('memory-search-rule-preset-panel')
	assert reopened.handle_memory_search_event('memory-search-rule-preset-load')
	assert reopened.memory_search.visible_matches() == results.matches
	assert reopened.memory_search.column_filter.draft[0].id != 42
	assert reopened.memory_search.column_filter.draft[0].options.case_sensitive
	assert reopened.handle_memory_search_event('memory-search-rule-apply')
	assert reopened.memory_search.visible_matches() == [second]

	assert reopened.handle_memory_search_event('memory-search-rule-preset-remove')
	assert reopened.memory_search.visible_matches() == [second]
	assert read_memory_column_presets(dir) or { panic(err) } == []
}

fn test_saving_memory_column_presets_uses_the_latest_archive_and_rejects_duplicates() {
	dir := os.join_path(os.temp_dir(), 'decomp-column-presets-${rand.uuid_v4()}')
	defer { os.rmdir_all(dir) or {} }
	rules := [MemoryColumnRule{ column: .label, text: 'loader' }]
	change_memory_column_presets(dir, 'Second', rules, false) or { panic(err) }
	items := change_memory_column_presets(dir, 'First', rules, false) or { panic(err) }
	assert items.map(it.name) == ['First', 'Second']
	if _ := change_memory_column_presets(dir, 'First', rules, false) {
		assert false, 'Duplicate preset was accepted'
	} else {
		assert err.msg().contains('already exists')
	}
	assert read_memory_column_presets(dir) or { panic(err) } == items
}
