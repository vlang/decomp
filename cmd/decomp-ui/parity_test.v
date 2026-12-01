module main

import ui2

fn test_program_diff_formats_analysis_and_project_changes() {
	report := format_diff_report('{
		"coordinates": "mapping_offset",
		"compared_bytes": 20,
		"changed_bytes": 1,
		"byte_ranges": [{"start":"0x4","length":1,"before_hex":"01","after_hex":"02"}],
		"instructions": {"changes":[{"start":"0x4","status":"added","before":null,"after":{"text":"ret","hex":"c3"}}]},
		"references": {"changes":[{"source":"0x4","kind":"register-read","status":"added","register":"esi","entry_register":"rsi","entry_bit":0,"argument_slot":1,"operand":0,"width":32}]},
		"data": {"changes":[]},
		"project": {"annotations":[],"bookmarks":[{"address":"0x4","status":"changed","before":{"type":"Note","category":"review","comment":"draft"},"after":{"type":"Note","category":"review","comment":"updated"}}]}
	}') or { panic(err) }
	assert report.contains('Relative to first mapping')
	assert report.contains('20 bytes compared  ·  1 changed')
	assert report.contains('− 01\n    + 02')
	assert report.contains('Instructions  ·  1')
	assert report.contains('    + ret  [c3]')
	assert !report.contains('− null')
	assert report.contains('esi ← rsi bit 0  ·  operand 0  ·  argument slot 1  ·  32 bits')
	assert report.contains('Data definitions  ·  0')
	assert report.contains('− Note review  draft\n    + Note review  updated')
}

fn test_workspace_tabs_dispatch_and_preserve_bookmark_draft() {
	mut app := Workbench{}
	tabs := workspace_tabs(.code, 67, 310)
	assert tabs.children.map(it.text) == ['Code', 'Annotations', 'Types', 'Control Flow', 'Call Tree',
		'References', 'Memory', 'Search Memory', 'Search Text', 'Strings', 'Symbols', 'Program Diff',
		'Transfer', 'Bookmarks']
	assert app.handle_annotation_event('workspace-annotations')
	assert app.page == .annotations
	assert app.handle_parity_event('workspace-diff')
	assert app.page == .program_diff
	assert app.handle_parity_event('workspace-bookmarks')
	assert app.page == .bookmarks
	app.bookmarks.loaded = true
	app.bookmarks.rows = [Bookmark{ address: '0x401000', kind: 'Warning', category: 'review', comment: 'draft' }]
	assert app.handle_parity_event('bookmark-row:0')
	app.bookmarks.comment = 'edited'
	assert app.handle_parity_event('workspace-code')
	assert app.handle_parity_event('workspace-bookmarks')
	assert app.bookmarks.comment == 'edited'
	assert app.bookmarks.selected == 0
	app.path = '/tmp/example'
	view := app.bookmarks_panel(ui2.rect(0, 0, 740, 500))
	assert view.children.any(it.text == 'Save Changes' && it.enabled)
	assert view.children.any(it.id == 'bookmark-address' && !it.enabled)
	app.reset_parity_views()
	assert !app.bookmarks.loaded
	assert app.bookmarks.selected == -1
}

fn test_bookmark_process_arguments_preserve_user_text() {
	mark := Bookmark{ address: '0x401000', kind: 'Note', category: '', comment: '--comment line\ncontinued' }
	set_args := edit_bookmark_args('/tmp/exe with spaces', 'set', mark)
	assert set_args == ['bookmark', '/tmp/exe with spaces', 'set', '--address', '0x401000', '--type',
		'Note', '--category', '', '--comment', '--comment line\ncontinued']
	remove_args := edit_bookmark_args('/tmp/exe with spaces', 'remove', mark)
	assert remove_args[2] == 'remove'
	assert remove_args[3..] == set_args[3..9]
}

fn test_instruction_comment_uses_address_column_and_utf16_offset() {
	text := '; 🧪\nblock 0x10 .. 0x20:\n  0x10  c3 ret\n    ; note\n  0x11  c3 ret\n  -> 0x10'
	assert listing_instruction_at(text, 0) == none
	for address in ['0x10', '0x11'] {
		_, selection := listing_reference_range(text, address) or { panic('missing instruction') }
		location, _ := ui2.code_editor_selection_to_native(text, selection)
		assert listing_instruction_at(text, location) or { '' } == address
	}
	// Keep the caret at a row boundary where Unicode widths make a difference.
	location := '; 🧪\nblock 0x10 .. 0x20:\n'.runes().len + 1
	assert listing_instruction_at(text, location) or { '' } == '0x10'
	assert listing_instruction_at('    ; 0x10', 6) == none
	assert listing_instruction_at('  -> 0x10', 6) == none
}

fn test_switching_annotation_kind_at_same_address_ignores_previous_reply() {
	mut app := Workbench{ selected: 0, functions: [Function{ address: '0x401000' }] }
	assert app.handle_annotation_event('workspace-annotations')
	mut query := ServiceRequest{}
	assert app.requests.try_pop(mut query) == .success
	assert query.op == 'function_annotations'
	assert app.handle_annotation_event('annotation-instruction')
	app.receive_annotations(Update{ annotation_target: AnnotationTarget{ address: query.address } })
	assert !app.annotation_ready()
	assert app.requests.try_pop(mut query) == .success
	assert query.op == 'line_annotations'
	assert query.address == '0x401000'
	app.receive_annotations(Update{
		annotation_target: AnnotationTarget{ address: query.address, instruction: true }
		annotations:       ServiceAnnotationFields{ has_project: true, comment: 'instruction note' }
	})
	assert app.annotation_ready()
	assert app.annotations.comment == 'instruction note'
	assert app.handle_annotation_event('annotation-open-code')
	assert app.page == .code && app.listing_site == '0x401000' && app.reveal_listing_site
}

fn test_signature_edits_preserve_other_annotation_fields() {
	current := ServiceAnnotationFields{
		name:        'inspect'
		sig:         'int inspect(int before)'
		comment:     'Keep this note.'
		can_rename:  true
		has_project: true
	}
	assert annotation_changes(current, current.name, '  ${current.sig}\n', current.comment) == []string{}
	assert annotation_changes(current, current.name, '', current.comment) == ['--clear-sig']
	assert annotation_changes(current, current.name, 'int inspect(\n  int after);', current.comment) == [
		'--sig',
		'int inspect(\n  int after);',
	]

	mut app := Workbench{
		page:                .annotations
		selected:            0
		functions:           [Function{ address: '0x401000', name: current.name }]
		displayed_signature: 'int inspect(int value)'
	}
	app.receive_annotations(Update{
		annotation_target: app.annotation_target()
		annotations:       current
	})
	assert app.annotations.sig == current.sig
	assert app.handle_annotation_event('annotation-use-displayed-signature')
	assert app.annotations.sig == app.displayed_signature
	assert app.annotations.current.sig == current.sig
	assert app.annotations.name == current.name && app.annotations.comment == current.comment
}

fn test_parameter_mode_loads_selected_override_and_obeys_signature_precedence() {
	mut app := Workbench{
		page:      .annotations
		selected:  0
		functions: [Function{ address: '0x401000' }]
	}
	app.receive_annotations(Update{
		annotation_target: app.annotation_target()
		annotations:       ServiceAnnotationFields{ has_project: true }
	})
	app.update_parameter_rows([
		ServiceParameter{ position: 1, name: 'head', location: 'rdi' },
		ServiceParameter{ position: 2, name: 'flags', location: 'rsi', name_override: 'flags', type_override: 'uint32_t' },
	])
	assert app.handle_annotation_event('annotation-parameters')
	assert app.handle_annotation_event('annotation-parameter-row:1')
	param := app.selected_parameter() or { panic('missing parameter') }
	assert param.position == 2 && app.annotations.parameter.name == 'flags'
	assert app.parameter_ready(param)
	assert parameter_changes(param, 'options', '') == ['--name', 'options', '--clear-type']
	app.annotations.current = ServiceAnnotationFields{ has_project: true, sig: 'int f(int value)' }
	assert !app.parameter_ready(param)
}

fn test_frame_mode_distinguishes_bases_and_retains_selected_slot_after_refresh() {
	mut app := Workbench{
		page:      .annotations
		selected:  0
		functions: [Function{ address: '0x401000' }]
	}
	app.receive_annotations(Update{
		annotation_target: app.annotation_target()
		annotations:       ServiceAnnotationFields{ has_project: true }
	})
	local := ServiceFrameSlot{ offset: '-0x18', kind: 'memory', can_rename: true }
	aligned := ServiceFrameSlot{ offset: '-0x18', base: 1, kind: 'memory' }
	assert app.handle_annotation_event('annotation-frame')
	app.update_frame_rows([aligned, local])
	assert app.annotations.frame.key == local.key()
	assert app.frame_name_ready(local) && !app.frame_name_ready(aligned)
	assert app.handle_annotation_event('annotation-frame-row:0')
	assert app.annotations.frame.key == aligned.key()
	app.update_frame_rows([local, aligned])
	assert app.annotations.frame.key == aligned.key()
	assert app.handle_annotation_event('annotation-function')
	assert !app.annotations.frame_mode
}
