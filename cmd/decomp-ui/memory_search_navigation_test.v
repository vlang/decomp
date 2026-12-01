module main

import os
import rand
import ui2

fn test_memory_search_open_key_works_in_code_and_memory_without_taking_text_focus() {
	mut app := Workbench{ format: 'ELF', page: .code }
	s := ui2.KeyEvent{ code: .s }
	assert app.memory_search_key_action(s, filter_id) == ''
	assert app.memory_search_key_action(s, ui2.code_editor_text_id('listing-0-0')) == 'workspace-memory-search'
	assert app.memory_search_key_action(ui2.KeyEvent{ ...s, cmd: true }, '') == ''
	assert app.memory_search_key_action(ui2.KeyEvent{ ...s, repeat: true }, '') == ''
	app.page = .memory
	assert app.memory_search_key_action(s, memory_address_id) == ''
	assert app.memory_search_key_action(s, '') == 'workspace-memory-search'
	app.page = .memory_search
	assert app.memory_search_key_action(s, memory_search_pattern_id) == ''
}

fn test_memory_search_return_opens_the_focused_result_and_keeps_back_history() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.navigation.double_click = true
	app.memory_search.result = ServiceMemorySearch{
		matches: [ServiceMemoryBytes{ address: '0x1000', length: 1 }]
	}
	key := ui2.KeyEvent{ code: .enter }
	assert app.memory_search_key_action(key, '') == ''
	assert app.handle_workbench_event('memory-search-hit:0x1000')
	assert app.memory_search_key_action(key, memory_search_pattern_id) == ''
	assert app.memory_search_key_action(key, memory_search_filter_id) == ''
	assert app.memory_search_key_action(ui2.KeyEvent{ code: .kp_enter }, 'memory-search-hit:0x1000') == 'memory-search-open-match'
	action := app.memory_search_key_action(key, '')
	assert action == 'memory-search-open-match'
	assert app.handle_workbench_event(action)
	assert app.page == .memory && app.memory.wanted? == 0x1000
	assert app.history.back.last().page == .memory_search
}

fn test_memory_search_row_keys_follow_visible_order_and_keep_checks_separate() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.result = ServiceMemorySearch{
		matches: []ServiceMemoryBytes{len: 5, init: ServiceMemoryBytes{ address: '0x100${index}', length: 1 }}
	}
	app.memory_search.navigation.rows_frame = ui2.rect(0, 0, 400, 2 * memory_search_row_height)
	assert !app.memory_search.navigation.double_click
	down := ui2.KeyEvent{ code: .down }
	assert !app.move_memory_search_focus(down, memory_search_start_id)
	assert !app.move_memory_search_focus(ui2.KeyEvent{ code: .end }, memory_search_filter_id)
	assert app.move_memory_search_focus(down, memory_search_pattern_id)
	assert app.memory_search.focused_match() == '0x1000'
	assert app.memory_search.selected_matches.len == 0
	space := app.memory_search_key_action(ui2.KeyEvent{ code: .space }, '')
	assert space == 'memory-search-select:0x1000'
	assert app.memory_search_key_action(ui2.KeyEvent{ code: .space, repeat: true }, '') == ''
	assert app.handle_workbench_event(space)
	assert app.move_memory_search_focus(ui2.KeyEvent{ code: .page_down }, '')
	assert app.memory_search.focused_match() == '0x1002'
	assert app.move_memory_search_focus(ui2.KeyEvent{ code: .end }, '')
	assert app.memory_search.focused_match() == '0x1004'
	assert app.move_memory_search_focus(ui2.KeyEvent{ code: .up, repeat: true }, '')
	assert app.memory_search.focused_match() == '0x1003'
	assert '0x1000' in app.memory_search.selected_matches && app.memory_search.selected_matches.len == 1
	app.edit_memory_match_filter('0x1002')
	assert app.memory_search.focused_match() == ''
	assert app.move_memory_search_focus(ui2.KeyEvent{ code: .home }, '')
	assert app.memory_search.focused_match() == '0x1002'
	action := app.memory_search_key_action(ui2.KeyEvent{ code: .enter }, '')
	assert action == 'memory-search-open-match'
	assert app.handle_workbench_event(action)
	assert app.page == .memory && app.memory.wanted? == 0x1002
}

fn test_memory_search_table_shortcuts_preserve_text_field_commands() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.result = ServiceMemorySearch{ matches: [ServiceMemoryBytes{ address: '0x1000', length: 1 }] }
	select_all := ui2.KeyEvent{ code: .a, cmd: $if macos { true } $else { false }, ctrl: $if macos { false } $else { true } }
	copy := ui2.KeyEvent{ ...select_all, code: .c }
	assert app.memory_search_key_action(select_all, '') == ''
	app.memory_search.navigation.focused = '0x1000'
	assert app.memory_search_key_action(select_all, '') == 'memory-search-check-all-matches'
	assert app.memory_search_key_action(copy, 'memory-search-hit:0x1000') == 'memory-search-copy-rows'
	assert app.memory_search_key_action(copy, 'memory-search-select:0x1000') == 'memory-search-copy-rows'
	assert app.memory_search_key_action(select_all, memory_search_pattern_id) == ''
	assert app.memory_search_key_action(copy, memory_search_filter_id) == ''
	assert app.memory_search_key_action(ui2.KeyEvent{ ...copy, shift: true }, '') == ''
	app.memory_search.show_recent = true
	assert app.memory_search_key_action(copy, '') == ''
}

fn test_memory_search_navigation_double_click_stays_on_same_row() {
	mut nav := MemorySearchNavigation{ double_click: true }
	assert !nav.activate('0x1000', false, 1)
	assert !nav.activate('0x1001', true, 2)
	assert nav.activate('0x1001', true, 3)
	nav.clear_focus()
	assert !nav.activate('0x1001', true, 4)
}

fn test_memory_search_navigation_preference_and_focused_row() {
	dir := os.join_path(os.temp_dir(), 'decomp-memory-navigation-${rand.uuid_v4()}')
	defer { os.rmdir_all(dir) or {} }
	mut app := Workbench{ page: .memory_search, format: 'ELF', preference_dir: dir }
	app.memory_search.result = ServiceMemorySearch{
		matches: [ServiceMemoryBytes{ address: '0x1000', length: 1 },
			ServiceMemoryBytes{ address: 'file:0x1001', length: 2 }]
	}
	assert !app.memory_search.navigation.double_click
	assert app.handle_memory_search_event('memory-search-single-click')
	mut next := Workbench{ preference_dir: dir }
	next.load_memory_search_navigation()
	assert next.memory_search.navigation.double_click
	assert app.handle_memory_search_event('memory-search-hit:0x1000')
	assert app.page == .memory_search
	assert app.memory_search.focused_match() == '0x1000'
	assert app.handle_memory_search_event('memory-search-select:0x1000')
	assert app.handle_memory_search_event('memory-search-hit:file:0x1001')
	assert app.memory_search.focused_match() == 'file:0x1001'
	assert '0x1000' in app.memory_search.selected_matches
	app.edit_memory_match_filter('0x1000')
	assert app.memory_search.focused_match() == ''
	assert app.handle_memory_search_event('memory-search-open-match')
	assert app.page == .memory_search
	app.edit_memory_match_filter('')
	assert app.memory_search.focused_match() == ''
	assert app.handle_memory_search_event('memory-search-hit:file:0x1001')
	assert app.handle_memory_search_event('memory-search-open-match')
	assert app.page == .memory && app.memory.wanted? == 0x1001 && app.memory.wanted_file
}
