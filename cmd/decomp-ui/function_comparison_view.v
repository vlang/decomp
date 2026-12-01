module main

import math
import os
import ui2

fn (row FunctionMatch) summary() string {
	if row.status == 'ambiguous' { return 'Ambiguous  ·  ${row.candidates} candidates' }
	if row.status == 'added' { return 'Added' }
	if row.status == 'removed' { return 'Removed' }
	evidence := match row.evidence {
		'symbol' { 'Symbol match' }
		'exact_bytes' { 'Byte match' }
		'masked_signature' { 'Masked signature match' }
		else { 'Matched' }
	}
	code := match row.code {
		'identical_bytes' { 'Same bytes' }
		'same_masked_signature' { 'Same masked signature' }
		'different' { 'Changed bytes' }
		else { 'Bytes unavailable' }
	}
	return '${evidence}  ·  ${code}' + if row.moved { '  ·  Moved' } else { '' }
}

fn (app &Workbench) comparison_row(position int, frame ui2.Rect) ui2.Element {
	index := app.function_comparison.matches[position]
	row := app.function_comparison.report.functions[index]
	active := app.function_comparison.selected == index
	left := if f := row.before { '${f.name}  ${f.address}' } else { '—' }
	right := if f := row.after { '${f.name}  ${f.address}' } else { '—' }
	summary := row.summary()
	return ui2.Element{
		...ui2.button_view('function-comparison-row:${index}', frame, ui2.BoxStyle{
			bg:            if active { selected_bg } else { panel_bg }
			border_bottom: 1
			border_color:  border
		}, [
			label(left, 8, 3, frame.width - 16, 18, 12, text_fg, active),
			label(right, 8, 21, frame.width - 16, 18, 12, text_fg, active),
			label(summary, 8, 40, frame.width - 16, 18, 11, if active { accent } else { muted },
				false),
		])
		accessibility_label: 'Before ${left}, After ${right}, ${summary}'
	}
}

fn (mut app Workbench) scroll_comparison_list() {
	app.function_comparison.list_scroll = ui2.scroll_offset(function_pair_list_id)
	view := &app.function_comparison
	layout := ui2.virtual_list_fixed(view.matches.len, function_pair_row_height, 0) or { return }
	visible := layout.range(view.list_height, view.list_scroll, 3)
	if visible.start != view.list_visible.start || visible.end != view.list_visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) comparison_list(frame ui2.Rect) ui2.Element {
	layout := ui2.virtual_list_fixed(app.function_comparison.matches.len, function_pair_row_height, 0) or {
		panic(err)
	}
	app.function_comparison.list_height = frame.height
	app.function_comparison.list_visible = layout.range(frame.height,
		app.function_comparison.list_scroll, 3)
	return ui2.virtual_list(
		id:                  function_pair_list_id
		frame:               frame
		layout:              layout
		offset:              app.function_comparison.list_scroll
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: 'Function match results'
		item:                fn [app] (index int, frame ui2.Rect) ui2.Element {
			return app.comparison_row(index, frame)
		}
	) or { panic(err) }
}

fn comparison_field(id string, title string, value string, frame ui2.Rect, ready bool, submit string) ui2.Element {
	return ui2.Element{
		...ui2.text_field_with_change_and_submit(id, submit, title, value, frame,
			ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
			ui2.keyboard_default)
		accessibility_label: title
		autocorrect:         false
		enabled:             ready
	}
}

fn (mut app Workbench) comparison_sidebar(frame ui2.Rect) ui2.Element {
	view := &app.function_comparison
	ready := view.loaded
	mut children := [
		comparison_field(function_comparison_query_id, 'Filter functions by name or address',
			view.query, ui2.rect(8, 8, frame.width - 16, 29), ready, ''),
		workspace_button('function-comparison-filter:', 'All', ui2.rect(8, 44, 39, 28), view.filter == '',
			ready),
		workspace_button('function-comparison-filter:changed', 'Changed Bytes',
			ui2.rect(53, 44, 101, 28), view.filter == 'changed', ready),
		workspace_button('function-comparison-filter:unpaired', 'Unpaired',
			ui2.rect(160, 44, 73, 28), view.filter == 'unpaired', ready),
	]
	count := view.matches.len
	status := if view.matching {
		'Matching functions…'
	} else if view.loaded {
		'${count} of ${view.report.functions.len} functions and pairs'
	} else {
		''
	}
	children << label(status, 8, 77, frame.width - 16, 21, 12, muted, false)
	if count > 0 {
		children << app.comparison_list(ui2.rect(1, 103, frame.width - 2, math.max(frame.height - 105, 1)))
	} else if view.loaded {
		children << label('No functions match these filters.', 8, 103, frame.width - 16, 26,
			12, muted, false)
	}
	return panel(frame, children)
}

fn comparison_side_title(side string, file string, function ?ComparisonFunction) string {
	f := function or { return '${side} · No paired function' }
	return '${side} · ${f.name}  ${f.address}  ·  ${os.file_name(file)}'
}

fn (app &Workbench) function_diff_config(frame ui2.Rect) ui2.DiffViewConfig {
	return ui2.DiffViewConfig{
		id:                  function_comparison_diff_id
		frame:               frame
		state:               app.function_comparison.diff
		scroll_y:            app.function_comparison.diff_scroll
		header_visible:      false
		change_indicator:    .bars
		hunk_separator:      .simple
		accessibility_label: 'Side-by-side function comparison'
		theme:               ui2.ComponentTheme{
			...ui2.component_theme(true)
			background:       panel_bg
			foreground:       text_fg
			muted:            header_bg
			muted_foreground: muted
			border:           border
			primary:          accent
		}
	}
}

fn (mut app Workbench) comparison_details(frame ui2.Rect) ui2.Element {
	view := &app.function_comparison
	current := view.text_loaded && view.pair == view.text.pair
	diff_error := if view.assembly { view.text.asm_error } else { view.text.code_error }
	can_diff := current && diff_error == ''
	can_jump := can_diff && view.diff.change_rows().len > 0
	status := if view.selected >= 0 {
		view.report.functions[view.selected].summary()
	} else if view.pair.before != none {
		'Manual pair'
	} else {
		''
	}
	can_open := if f := view.pair.before { app.function_index(f.address) >= 0 } else { false }
	wide := frame.width >= 684
	control_y := if wide { 7.0 } else { 42.0 }
	control_x := if wide { 216.0 } else { 8.0 }
	metadata_y := control_y + 35
	mut children := [
		workspace_button('function-comparison-pseudocode', 'Pseudocode', ui2.rect(8, 7, 97, 28),
			!view.assembly, view.loaded),
		workspace_button('function-comparison-assembly', 'Disassembly', ui2.rect(111, 7, 99, 28),
			view.assembly, view.loaded),
	]
	compact := !wide && frame.width < 402
	children << [
		workspace_button('function-comparison-previous', if compact {
			'←'
		} else {
			'Previous Change'
		},
			ui2.rect(control_x, control_y, if compact { 34 } else { 111 }, 28), false, can_jump),
		workspace_button('function-comparison-next', if compact { '→' } else { 'Next Change' },
			ui2.rect(control_x + if compact { 40 } else { 117 }, control_y,
				if compact { 34 } else { 93 }, 28), false, can_jump),
		workspace_button('function-comparison-collapse', if view.collapse {
			'Show Full'
		} else {
			'Collapse Unchanged'
		},
			ui2.rect(control_x + if compact { 80 } else { 216 }, control_y, 130, 28),
			view.collapse, can_diff),
	]
	open_w := 104.0
	open_x := frame.width - open_w - 8
	open_y := if wide { control_y } else { 7.0 }
	if can_open && (wide || frame.width >= 330) {
		children << workspace_button('function-comparison-open', 'Open Before',
			ui2.rect(open_x, open_y, open_w, 28), false, true)
	}
	children << label(status, 8, metadata_y, frame.width - 16, 22, 12, muted, false)
	before := comparison_side_title('Before', app.path, view.pair.before)
	after := comparison_side_title('After', app.program_diff.target, view.pair.after)
	half := (frame.width - 20) / 2
	children << [
		label(before, 8, metadata_y + 25, half, 23, 12, text_fg, true),
		label(after, 12 + half, metadata_y + 25, half, 23, 12, text_fg, true),
	]
	top := metadata_y + 53
	diff_frame := ui2.rect(6, top, frame.width - 12, math.max(frame.height - top - 6, 1))
	app.function_comparison.diff_frame = diff_frame
	if can_diff {
		children << ui2.diff_view(app.function_diff_config(diff_frame)) or { panic(err) }
	} else {
		note := if view.moving_to_pair() {
			'Reading function text…'
		} else if current {
			diff_error
		} else if view.note != '' {
			view.note
		} else if app.program_diff.target == '' {
			'Choose an executable to compare.'
		} else {
			'Select a function or pair to compare.'
		}
		children << code_panel_note('function-comparison-note', note, ui2.rect(9, top,
			frame.width - 18, 74), 13)
		if (current && diff_error != '') || view.note != '' {
			children << workspace_button('function-comparison-retry', 'Retry',
				ui2.rect(8, top + 77, 61, 28), false, !view.matching && !view.reading)
		}
	}
	return panel(frame, children)
}

fn (view &FunctionComparisonView) moving_to_pair() bool {
	return view.reading && (view.pair.before != none || view.pair.after != none)
}

fn (mut app Workbench) function_comparison_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 885
	minimum := if wide { 460.0 } else { 680.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('function-comparison-scroll', frame, workspace_bg, .vertical_only, [
			app.function_comparison_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.function_comparison_contents(frame, wide)
}

fn (mut app Workbench) function_comparison_contents(frame ui2.Rect, wide bool) ui2.Element {
	view := &app.function_comparison
	compact := frame.width < 425
	button_y := if compact { 39.0 } else { 7.0 }
	path_y := if compact { 73.0 } else { 41.0 }
	mut children := [
		label('Compare Functions', 12, 4, frame.width - if compact { 24 } else { 254 },
			31, 15, text_fg, true),
		workspace_button('function-comparison-target', 'Choose After…',
			ui2.rect(frame.width - 125, button_y, 113, 29), false, app.format != '' && !app.program_diff.busy && app.transfer.job == .idle),
		workspace_button('function-comparison-manual', 'Manual Pair',
			ui2.rect(frame.width - 224, button_y, 92, 29), view.manual, view.loaded),
		label('Before   ${app.path}', 12, path_y, frame.width - 24, 20, 12, muted, false),
		label('After      ${present_path(app.program_diff.target)}', 12, path_y + 22, frame.width - 24, 20, 12,
			muted, false),
	]
	mut top := path_y + 54
	if view.manual {
		field_width := (frame.width - 26) / 2
		children << [
			label('Before name or address', 9, top, field_width, 21, 12, muted, false),
			label('After name or address', field_width + 16, top, field_width, 21, 12, muted,
				false),
			comparison_field(function_comparison_left_id, 'Before function name or address',
				view.before_query, ui2.rect(8, top + 22, field_width, 29), view.loaded,
				'function-comparison-pair'),
			comparison_field(function_comparison_right_id, 'After function name or address',
				view.after_query, ui2.rect(field_width + 16, top + 22, field_width, 29), view.loaded,
				'function-comparison-pair'),
			workspace_button('function-comparison-pair', 'Compare Pair', ui2.rect(8, top + 58, 110, 29),
				true, view.loaded && view.before_query.trim_space() != '' && view.after_query.trim_space() != ''),
			label(view.pair_error, 126, top + 58, frame.width - 134, 29, 12, muted, false),
		]
		top += 97
	}
	width := if wide { math.min(320.0, frame.width * 0.29) } else { frame.width - 16 }
	height := if wide { math.max(frame.height - top - 8, 115) } else { 207.0 }
	details := if wide {
		ui2.rect(width + 16, top, frame.width - width - 24, height)
	} else {
		ui2.rect(8, top + height + 8, width, math.max(frame.height - top - height - 16, 170))
	}
	children << app.comparison_sidebar(ui2.rect(8, top, width, height))
	children << app.comparison_details(details)
	return panel(frame, children)
}
