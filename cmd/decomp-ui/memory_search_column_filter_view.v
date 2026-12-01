module main

import ui2

const memory_column_rule_wide = 730.0

fn memory_column_rule_height(width f64) f64 {
	return if width >= memory_column_rule_wide { 34.0 } else { 98.0 }
}

fn (view &MemorySearchView) column_filter_height(width f64) f64 {
	if !view.column_filter.open || !view.show_match_table() { return 0 }
	note_height := if view.column_filter.error == '' { 0.0 } else { 30.0 }
	body_width := width - 24
	return view.column_filter_controls_height(body_width) + 10 + note_height +
		f64(view.column_filter.draft.len) * memory_column_rule_height(body_width)
}

fn (view &MemorySearchView) column_filter_controls_height(width f64) f64 {
	header := if width < 360 { 70.0 } else { 38.0 }
	if !view.column_filter.presets.open { return header }
	presets := if width < 430 { 98.0 } else { 66.0 }
	note := if view.column_filter.presets.note == '' { 0.0 } else { 28.0 }
	return header + presets + note
}

fn (view &MemorySearchView) memory_column_filter_panel(width f64, y f64, enabled bool) ui2.Element {
	editor := &view.column_filter
	body_width := width - 24
	edited := editor.draft != view.table.rules
	mut children := [
		workspace_button('memory-search-rule-add', 'Add Rule', ui2.rect(6, 6, 72, 27), false, enabled),
		workspace_button('memory-search-rule-apply', 'Apply Rules', ui2.rect(84, 6, 83, 27),
			false, enabled && edited),
		workspace_button('memory-search-rule-clear', 'Clear Rules', ui2.rect(173, 6, 79, 27),
			false, enabled && (editor.draft.len > 0 || view.table.rules.len > 0)),
	]
	stack_presets := body_width < 360
	children << workspace_button('memory-search-rule-preset-panel', 'Presets…',
		ui2.rect(if stack_presets { 6.0 } else { 258.0 }, if stack_presets { 38.0 } else { 6.0 },
			85, 27), editor.presets.open, enabled)
	if body_width >= 460 {
		children << label('${view.table.rules.len} applied', 355, 6, 96, 27, 12, muted, false)
	}
	if editor.presets.open {
		children << view.memory_column_preset_controls(body_width, if stack_presets {
			70.0
		} else {
			38.0
		},
			enabled)
	}
	mut row_y := view.column_filter_controls_height(body_width)
	if editor.error != '' {
		children << ui2.Element{
			...label(editor.error, 10, row_y, body_width - 20, 26, 12, text_fg, false)
			tooltip: editor.error
		}
		row_y += 30
	}
	for index, rule in editor.draft {
		children << memory_column_rule_row(rule, index, body_width, row_y, enabled)
		row_y += memory_column_rule_height(body_width)
	}
	return ui2.view('', ui2.rect(12, y, body_width, view.column_filter_height(width) - 6),
		ui2.BoxStyle{ bg: workspace_bg, radius: 5 }, children)
}

fn (view &MemorySearchView) memory_column_preset_controls(width f64, y f64, enabled bool) []ui2.Element {
	presets := &view.column_filter.presets
	content_width := if width > 620 { 620.0 } else { width }
	stack := content_width < 430
	save_x := content_width - 108
	load_x := if stack { 6.0 } else { content_width - 211 }
	load_y := y + if stack { 64.0 } else { 32.0 }
	choose_width := if stack { content_width - 12 } else { load_x - 12 }
	choices := if presets.items.len > 0 { presets.items.map(it.name) } else { ['No saved presets'] }
	selected := if presets.selected != '' { presets.selected } else { choices[0] }
	mut children := [
		ui2.Element{
			...ui2.text_field_with_change(memory_column_preset_name_id, 'Preset name', presets.name,
				ui2.rect(6, y, save_x - 12, 27), ui2.BoxStyle{ bg: header_bg, radius: 5 },
				ui2.TextStyle{ color: text_fg, size: 13 }, ui2.keyboard_default)
			enabled:             enabled
			autocorrect:         false
			accessibility_label: 'Preset name'
		},
		workspace_button('memory-search-rule-preset-save', 'Save Preset', ui2.rect(save_x, y, 102, 27),
			false, enabled && presets.name.trim_space() != '' && view.column_filter.draft.len > 0),
		memory_column_dropdown(memory_column_preset_picker_id, selected, choices, 'Saved presets',
			ui2.rect(6, y + 32, choose_width, 27), enabled && presets.items.len > 0),
		workspace_button('memory-search-rule-preset-load', 'Load Preset', ui2.rect(load_x, load_y, 96, 27),
			false, enabled && presets.selected != ''),
		workspace_button('memory-search-rule-preset-remove', 'Remove Preset',
			ui2.rect(load_x + 102, load_y, 103, 27), false, enabled && presets.selected != ''),
	]
	if presets.note != '' {
		children << ui2.Element{
			...label(presets.note, 6, load_y + 30, width - 12, 24, 12, muted, false)
			tooltip: presets.note
		}
	}
	return children
}

fn memory_column_dropdown(action string, value string, choices []string, title string, frame ui2.Rect, enabled bool) ui2.Element {
	return ui2.Element{
		...ui2.dropdown(action, value, choices, frame, ui2.BoxStyle{ bg: header_bg, radius: 5 },
			ui2.TextStyle{ color: text_fg, size: 12 })
		enabled:             enabled
		accessibility_label: title
		tooltip:             '${title} · ${value}'
	}
}

fn memory_column_rule_row(rule &MemoryColumnRule, index int, width f64, y f64, enabled bool) []ui2.Element {
	wide := width >= memory_column_rule_wide
	stack_junction := width < 310
	rule_title := 'Rule ${index + 1}'
	column_x := if stack_junction { 10.0 } else { 84.0 }
	field_width := if wide { 119.0 } else { (width - column_x - 16) / 2 }
	mode_x := column_x + field_width + 6
	mode_width := if wide { 108.0 } else { field_width }
	value_x := if wide {
		mode_x + mode_width + 6
	} else if stack_junction {
		84.0
	} else {
		10.0
	}
	value_y := if wide { y } else { y + 32 }
	value_width := if wide { width - 270 - value_x } else { width - value_x - 10 }
	junction_y := if stack_junction { value_y } else { y }
	flags_x := if wide { width - 264 } else { 10.0 }
	flags_y := if wide { y } else { y + 64 }
	remove_x := if wide { width - 73 } else { width - 68 }
	mut elements := [
		memory_column_dropdown('memory-search-rule-column:${rule.id}', rule.column.title(),
			memory_search_column_order.map(it.title()), '${rule_title} column',
			ui2.rect(column_x, y, field_width, 26), enabled),
		memory_column_dropdown('memory-search-rule-mode:${rule.id}', rule.options.mode.title(),
			memory_column_rule_modes.map(it.title()), '${rule_title} condition',
			ui2.rect(mode_x, y, mode_width, 26), enabled),
		ui2.Element{
			...ui2.text_field_with_change('memory-search-rule-text:${rule.id}', 'Value', rule.text,
				ui2.rect(value_x, value_y, value_width, 26), ui2.BoxStyle{ bg: header_bg, radius: 5 },
				ui2.TextStyle{ color: text_fg, size: 13 }, ui2.keyboard_default)
			enabled:             enabled && rule.options.mode != .empty
			autocorrect:         false
			accessibility_label: '${rule_title} value'
		},
		ui2.Element{
			...diff_option('memory-search-rule-case:${rule.id}', 'Case sensitive', rule.options.case_sensitive,
				ui2.rect(flags_x, flags_y, 112, 26), enabled && rule.options.mode != .empty)
			accessibility_label: '${rule_title} case sensitive'
		},
		ui2.Element{
			...diff_option('memory-search-rule-invert:${rule.id}', 'Invert', rule.options.inverted,
				ui2.rect(flags_x + 116, flags_y, 61, 26), enabled)
			accessibility_label: 'Invert rule ${index + 1}'
		},
		ui2.Element{
			...workspace_button('memory-search-rule-remove:${rule.id}', 'Remove', ui2.rect(remove_x, flags_y,
				58, 26), false, enabled)
			accessibility_label: 'Remove rule ${index + 1}'
		},
	]
	if index == 0 {
		elements << label('Where', 10, junction_y, 68, 26, 12, muted, true)
	} else {
		elements << memory_column_dropdown('memory-search-rule-logic:${rule.id}',
			if rule.starts_group { 'OR' } else { 'AND' }, ['AND', 'OR'], '${rule_title} junction',
			ui2.rect(10, junction_y, 68, 26), enabled)
	}
	return elements
}
