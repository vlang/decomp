module main

import math
import ui2

const memory_search_row_height = 31.0
const memory_search_narrow_width = 420.0
const memory_search_preview_height = 54.0
const memory_search_recent_row_height = 46.0
const memory_search_select_width = 30.0
const memory_search_actions_width = 884.0
const memory_search_output_width = 620.0
const memory_search_pager_width = 424.0
const memory_search_filter_height = 34.0
const memory_search_open_match_height = 34.0
const memory_search_changed_fg = u32(0xff9999)
const memory_search_filter_settings_width = 560.0
const memory_search_column_option_height = 32.0

fn memory_search_field(id string, hint string, title string, value string, frame ui2.Rect, enabled bool) ui2.Element {
	submit := if id == memory_search_find_from_id {
		'memory-search-find-next'
	} else {
		'memory-search-run'
	}
	return ui2.Element{
		...ui2.text_field_with_change_and_submit(id, submit, hint, value, frame,
			ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 }, ui2.keyboard_default)
		enabled:             enabled
		autocorrect:         false
		accessibility_label: title
	}
}

fn memory_search_hex_text(hex string, limit int) string {
	length := math.min(hex.len / 2, limit)
	mut groups := []string{cap: length}
	for index in 0 .. length {
		groups << hex[index * 2..index * 2 + 2]
	}
	text := groups.join(' ')
	return if hex.len > length * 2 { '${text} …' } else { text }
}

fn memory_search_preview(hex string) string {
	return memory_search_hex_text(hex, 24)
}

fn (view &MemorySearchView) pattern_preview(frame ui2.Rect) ui2.Element {
	box := ui2.BoxStyle{ bg: workspace_bg, radius: 5 }
	if view.selection_seed != none {
		return ui2.view('', frame, box, [
			label('Reading selected bytes…', 8, 2, frame.width - 16, frame.height - 4, 12, muted, false),
		])
	}
	if view.preview_error != '' {
		message := ui2.label('', view.preview_error, ui2.rect(8, 2, frame.width - 16, frame.height - 4),
			ui2.TextStyle{ color: text_fg, size: 12, lines: 3 })
		return ui2.view('', frame, box, [
			ui2.Element{ ...message, tooltip: view.preview_error },
		])
	}
	if view.encoding == .regex {
		message := if view.pattern == '' {
			'Regular expressions match raw bytes. Use \\xNN for a byte value.'
		} else if view.preview_busy || view.preview_requested != view.preview_revision {
			'Validating regular expression…'
		} else {
			'Valid regular expression'
		}
		return ui2.view('', frame, box, [
			label(message, 8, 2, frame.width - 16, frame.height - 4, 12, text_fg, false),
		])
	}
	length := view.preview.bytes.len / 2
	bytes := if length == 0 { '—' } else { memory_search_hex_text(view.preview.bytes, length) }
	mask := if length == 0 { '—' } else { memory_search_hex_text(view.preview.mask, length) }
	viewport_width := frame.width - 55
	text_width := math.max(viewport_width, f64(bytes.len) * 8 + 8)
	lines := [
		memory_mono(bytes, ui2.rect(0, 0, text_width, 21), text_fg, .left, false),
		memory_mono(mask, ui2.rect(0, 21, text_width, 21), muted, .left, false),
	]
	viewport := ui2.rect(49, 0, viewport_width, frame.height)
	sequence := if text_width > viewport_width {
		ui2.scroll_with_mode(memory_search_preview_id, viewport, workspace_bg, .horizontal_only, lines)
	} else {
		ui2.view('', viewport, ui2.BoxStyle{ bg: workspace_bg }, lines)
	}
	return ui2.view('', frame, box, [
		label('Bytes', 8, 0, 38, 21, 12, muted, false),
		label('Mask', 8, 21, 38, 21, 12, muted, false),
		sequence,
	])
}

struct MemorySearchColumnFrame {
	column MemorySearchColumn
	frame  ui2.Rect
}

fn memory_search_column_size(column MemorySearchColumn) ui2.TableColumn {
	return match column {
		.address { ui2.TableColumn{ width: 145, min_width: 145 } }
		.bytes { ui2.TableColumn{ min_width: 111, flex: 1.5 } }
		.value { ui2.TableColumn{ min_width: 100 } }
		.label { ui2.TableColumn{ min_width: 84 } }
		.unit { ui2.TableColumn{ min_width: 108, flex: 1.5 } }
		.search_order { ui2.TableColumn{} }
	}
}

fn memory_search_column_frames(columns []MemorySearchColumn, width f64) []MemorySearchColumnFrame {
	mut frames := []MemorySearchColumnFrame{cap: columns.len}
	mut start := 0
	mut y := 0.0
	mut used := 0.0
	for index, column in columns {
		minimum := memory_search_column_size(column).min_width
		if index > start && used + minimum > width {
			layout_memory_search_column_row(columns[start..index], width, y, mut frames)
			start = index
			y += 25
			used = 0
		}
		used += minimum
	}
	layout_memory_search_column_row(columns[start..], width, y, mut frames)
	return frames
}

fn layout_memory_search_column_row(columns []MemorySearchColumn, width f64, y f64, mut frames []MemorySearchColumnFrame) {
	sizes := ui2.table_column_widths(columns.map(memory_search_column_size(it)), width)
	mut x := 0.0
	for index, column in columns {
		frames << MemorySearchColumnFrame{ column: column, frame: ui2.rect(x, y, sizes[index], 25) }
		x += sizes[index]
	}
}

fn memory_search_match_row(hit &ServiceMemoryBytes, id string, frame ui2.Rect, columns []MemorySearchColumnFrame, bg u32, enabled bool, double_click bool) ui2.Element {
	preview := memory_search_preview(hit.hex)
	value_color := if hit.changed { memory_search_changed_fg } else { text_fg }
	context := &hit.context
	description := [context.label, context.unit].filter(it != '').join(' · ')
	mut cells := []ui2.Element{cap: columns.len}
	for field in columns {
		area := field.frame
		span := ui2.rect(area.x + 10, area.y + 3, area.width - 18, 25)
		cells << match field.column {
			.address { memory_mono(hit.address, span, accent, .left, true) }
			.bytes { memory_mono(preview, span, value_color, .left, false) }
			.value { memory_mono(hit.value, span, value_color, .left, false) }
			.label {
				label(context.label, span.x, span.y, span.width, span.height, 12, text_fg, false)
			}
			.unit { label(context.unit, span.x, span.y, span.width, span.height, 12, muted, false) }
			.search_order { continue }
		}
	}
	hint := if context.unit_address != '' && context.unit_address != hit.address {
		'${description} at ${context.unit_address}'
	} else {
		description
	}
	caption := '${hit.address}, ${hit.length} bytes, ${preview}.'
	value_hint := if hit.value == '' { '' } else { 'Match value ${hit.value}' }
	change_hint := if hit.changed {
		'Changed · previous bytes ${memory_search_preview(hit.previous_hex)}'
	} else {
		''
	}
	details := [value_hint, change_hint, hint].filter(it != '')
	action_hint := if double_click { 'Double-click to open in Memory.' } else { 'Open in Memory.' }
	tooltip := if double_click {
		'Double-click to open ${hit.address} in Memory'
	} else {
		'Open ${hit.address} in Memory'
	}
	return ui2.Element{
		...ui2.button_view(id, frame, ui2.BoxStyle{ bg: bg }, cells)
		enabled:             enabled
		accessibility_label: '${caption} ${if details.len > 0 {
			details.join('. ') + '. '
		} else {
			''
		}}${action_hint}'
		tooltip:             '${tooltip}${if details.len > 0 {
			'\n' + details.join('\n')
		} else {
			''
		}}'
	}
}

fn (view &MemorySearchView) selectable_match_row(hit &ServiceMemoryBytes, id string, frame ui2.Rect, columns []MemorySearchColumnFrame, highlighted bool, alternate bool) ui2.Element {
	selected := hit.address in view.selected_matches
	focused := hit.address == view.navigation.focused
	bg := if selected || highlighted || focused {
		selected_bg
	} else if alternate {
		panel_bg
	} else {
		workspace_bg
	}
	return ui2.view('', frame, ui2.BoxStyle{ bg: bg }, [
		ui2.Element{
			...diff_option('memory-search-select:${hit.address}', '', selected,
				ui2.rect(7, 2, 23, 26), !view.busy)
			accessibility_label: 'Select match at ${hit.address}'
		},
		memory_search_match_row(hit, id, ui2.rect(memory_search_select_width, 0,
			frame.width - memory_search_select_width, frame.height), columns, bg, !view.busy,
			view.navigation.double_click),
	])
}

fn (mut view MemorySearchView) match_list(frame ui2.Rect, matches []ServiceMemoryBytes) ui2.Element {
	width := frame.width - memory_search_select_width
	columns := memory_search_column_frames(view.columns.visible(), width)
	header_height := columns.last().frame.y + 25
	header := columns.map(view.match_sort_header(it.column, it.frame, matches.len))
	match_height := columns.last().frame.y + memory_search_row_height
	body_height := math.max(frame.height - header_height, 1)
	view.navigation.row_height = match_height
	view.navigation.rows_frame = ui2.rect(frame.x, frame.y + header_height, frame.width, body_height)
	layout := ui2.virtual_list_fixed(matches.len, match_height, 0) or { panic(err) }
	list := ui2.virtual_list(
		id:                  memory_search_list_id
		frame:               ui2.rect(0, header_height, frame.width, body_height)
		layout:              layout
		offset:              ui2.scroll_offset(memory_search_list_id)
		theme:               ui2.ComponentTheme{ background: workspace_bg }
		accessibility_label: 'Memory search results'
		item:                fn [view, matches, columns] (index int, row ui2.Rect) ui2.Element {
			hit := &matches[index]
			return ui2.Element{
				...view.selectable_match_row(hit, 'memory-search-hit:${hit.address}', row,
					columns, hit.address == view.find_highlight, index % 2 == 1)
				key: hit.address
			}
		}
	) or { panic(err) }
	return ui2.view('', frame, ui2.BoxStyle{ bg: workspace_bg }, [
		ui2.view('', ui2.rect(0, 0, frame.width, header_height), ui2.BoxStyle{ bg: header_bg }, [
			ui2.Element{
				...diff_option('memory-search-select-all', '', matches.len > 0 && view.selected_matches.len == matches.len,
					ui2.rect(7, 0, 23, 25), !view.busy && matches.len > 0)
				accessibility_label: 'Toggle checks in the results list'
				tooltip:             'Check or clear the rows in the current list'
			},
			ui2.view('', ui2.rect(memory_search_select_width, 0, width, header_height), ui2.BoxStyle{ bg: header_bg }, header),
		]),
		ui2.Element{ ...list, persistent_scrollbars: true },
	])
}

fn (view &MemorySearchView) match_sort_header(column MemorySearchColumn, frame ui2.Rect, count int) ui2.Element {
	title := column.title()
	active := view.table.column == column
	indicator := if !active {
		''
	} else if view.table.descending {
		' ↓'
	} else {
		' ↑'
	}
	direction := if !active {
		'Search order'
	} else if view.table.descending {
		'Descending'
	} else {
		'Ascending'
	}
	return ui2.Element{
		...ui2.button_view('${memory_search_sort_prefix}${column}', frame, ui2.BoxStyle{
			bg:     if active { selected_bg } else { header_bg }
			radius: 3
		}, [
			label(title + indicator, 10, 0, frame.width - 13, frame.height,
				12, if active { accent } else { muted }, true),
		])
		enabled:             !view.busy && (count > 0 || view.table.active())
		accessibility_label: 'Sort by ${title}'
		accessibility_value: direction
		tooltip:             '${title} · ${direction}'
	}
}

fn (query &MemorySearchQuery) history_description() string {
	name := match query.encoding {
		.ascii { 'ASCII' }
		.utf8 { 'UTF-8' }
		.utf16le { 'UTF-16LE' }
		.utf16be { 'UTF-16BE' }
		else { query.encoding.str().capitalize() }
	}
	mut settings := [name]
	order := query.selected_byte_order()
	if order != '' { settings << '${order.capitalize()} endian' }
	if query.encoding == .decimal {
		sign := if query.unsigned { 'unsigned' } else { 'signed' }
		settings << '${query.width}-bit ${sign}'
	}
	if query.encoding.text() {
		if query.ignore_case { settings << 'Ignore case' }
		if query.escape_sequences { settings << 'Escapes' }
	}
	if !(query.instructions && query.defined_data && query.undefined_data) {
		if query.instructions { settings << 'Instructions' }
		if query.defined_data { settings << 'Defined data' }
		if query.undefined_data { settings << 'Undefined data' }
	}
	start_bound, end_bound := query.search_bounds()
	start := start_bound.trim_space()
	end := end_bound.trim_space()
	if start != '' || end != '' {
		lower := if start == '' { 'Start' } else { start }
		upper := if end == '' { 'End' } else { end }
		settings << if query.selection_scope.len > 0 {
			'Selection ${lower}–${upper}'
		} else {
			'${lower}–${upper}'
		}
	}
	if query.selection_scope.len > 1 { settings << '${query.selection_scope.len} selected ranges' }
	if query.file_bytes {
		settings << if query.loaded_blocks {
			'Loaded and file bytes'
		} else {
			'Unmapped file bytes'
		}
	}
	alignment := query.alignment.trim_space().int()
	if alignment > 1 { settings << 'Alignment ${alignment}' }
	return settings.join(' · ')
}

fn (view &MemorySearchView) recent_searches(frame ui2.Rect) ui2.Element {
	mut rows := []ui2.Element{cap: view.recent.len}
	for index, query in view.recent {
		pattern := query.pattern.replace_each(['\r', '\\r', '\n', '\\n', '\t', '\\t'])
		description := query.history_description()
		rows << ui2.Element{
			...ui2.button_view('memory-search-recent:${index}',
				ui2.rect(0, f64(index) * memory_search_recent_row_height, frame.width, memory_search_recent_row_height),
				ui2.BoxStyle{ bg: if index % 2 == 0 { workspace_bg } else { panel_bg } }, [
					memory_mono(pattern, ui2.rect(10, 2, frame.width - 20, 23), text_fg, .left, true),
					label(description, 10, 24, frame.width - 20, 18, 12, muted, false),
				])
			accessibility_label: '${pattern}, ${description}'
			tooltip:             '${pattern}\n${description}'
		}
	}
	return ui2.scroll('memory-search-recent-list', frame, workspace_bg, rows)
}

fn (mut app Workbench) memory_search_panel(frame ui2.Rect) ui2.Element {
	if app.memory_search.comparison.target != '' { return app.memory_comparison_panel(frame) }
	view := &app.memory_search
	width := frame.width
	narrow := width < memory_search_narrow_width
	ready := app.format != '' && !view.busy
	button_y := if narrow { 39.0 } else { 6.0 }
	button_x := math.max(12, width - 303)
	mut children := [
		label('Search Memory', 12, 6, if narrow { width - 24 } else { button_x - 20 }, 27,
			15, text_fg, true),
		workspace_button('memory-search-toggle-search', if view.hide_search {
			'Show Search'
		} else {
			'Hide Search'
		},
			ui2.rect(button_x, button_y, 102, 27), false, true),
		workspace_button('memory-search-toggle-options', if view.hide_options {
			'Show Options'
		} else {
			'Hide Options'
		},
			ui2.rect(button_x + 108, button_y, 104, 27), false, true),
		workspace_button('memory-search-recent', 'Recent', ui2.rect(button_x + 218, button_y,
			73, 27), view.show_recent, ready && view.recent.len > 0),
	]
	header_height := if narrow { 73.0 } else { 40.0 }
	viewport_height := math.max(frame.height - header_height, 1)
	viewport := ui2.rect(1, header_height, width - 2, viewport_height)
	mut body := []ui2.Element{}
	mut y := 0.0
	if !view.hide_search {
		controls, bottom := view.search_controls(width, y, ready)
		body << controls
		y = bottom
	} else if view.pattern != '' {
		pattern := view.pattern.replace_each(['\r', '\\r', '\n', '\\n', '\t', '\\t'])
		summary := '${pattern}  ·  ${view.history_description()}'
		body << ui2.Element{
			...label(summary, 12, y, width - 24, 28, 12, muted, false)
			tooltip: summary
		}
		y += 35.0
	}
	if !view.hide_options {
		options, bottom := app.memory_search_options(width, y, ready)
		body << options
		y = bottom
	}
	find_controls, status_y := view.find_controls(width, y, ready)
	body << find_controls
	action_height := if width < memory_search_actions_width { 31.0 } else { 0.0 }
	pager_height := if width < memory_search_pager_width { 31.0 } else { 0.0 }
	results_height := if view.show_match_table() {
		columns := memory_search_column_frames(view.columns.visible(), width - 24 - memory_search_select_width)
		memory_result_filter_controls_height(width) + view.match_filter_settings_height(width) +
			view.column_filter_height(width) + view.match_column_options_height(width) + view.match_open_height() + view.match_scan_height(width) +
			2 * columns.last().frame.y +
			if width < memory_search_output_width { 31.0 } else { 0.0 }
	} else {
		0.0
	}
	height := math.max(viewport_height,
		status_y + 119 + action_height + pager_height + results_height)
	body << app.memory_search_results(width, height, status_y, ready)
	if height > viewport_height {
		children << ui2.scroll_with_mode(memory_search_panel_scroll_id, viewport, panel_bg, .vertical_only, [
			ui2.view('', ui2.rect(0, 0, width, height), ui2.BoxStyle{ bg: panel_bg }, body),
		])
	} else {
		children << ui2.view('', viewport, ui2.BoxStyle{ bg: panel_bg }, body)
	}
	return panel(frame, children)
}

fn memory_search_options_height(encoding MemorySearchEncoding) f64 {
	if encoding == .decimal || encoding.text() { return 70 }
	if encoding.numeric() || encoding == .hex { return 35 }
	return 0
}

fn (view &MemorySearchView) search_controls(width f64, y f64, ready bool) ([]ui2.Element, f64) {
	offset := if width < 495 { 34.0 } else { 0.0 }
	preview_bottom := y + 72 + offset + memory_search_preview_height
	can_combine := view.can_combine()
	show_combine := can_combine && view.combine_menu
	menu_columns := if width >= 624 { 5 } else { 2 }
	menu_height := if show_combine { f64((5 + menu_columns - 1) / menu_columns) * 34 } else { 0.0 }
	range_y := preview_bottom + menu_height
	range_width := (width - 31) / 2
	can_search := ready && view.pattern != '' && view.has_search_scope()
	selection_only := view.selection_scope.len > 0
	start, end := view.search_bounds()
	pattern_hint := match view.encoding {
		.hex { 'Hex groups, e.g. 1234 8? .' }
		.binary { 'Binary bytes, e.g. 01111111 01??01.1' }
		.decimal { 'Decimal integers, e.g. 42 120' }
		.float, .double { 'Floating-point values, e.g. 3.14 -0.0' }
		.regex { 'Regular expression, e.g. ID=[0-9]+' }
		else {
			if view.escape_sequences { 'Text, e.g. Line\\n' } else { 'Literal text' }
		}
	}
	mut children := [
		workspace_button('memory-search-hex', 'Hex', ui2.rect(12, y, 46, 28), view.encoding == .hex, ready),
		workspace_button('memory-search-binary', 'Binary', ui2.rect(64, y, 59, 28), view.encoding == .binary, ready),
		workspace_button('memory-search-text', 'Text', ui2.rect(129, y, 58, 28), view.encoding.text(), ready),
	]
	format_x := if offset > 0 { 12.0 } else { 193.0 }
	format_y := y + offset
	children << [
		workspace_button('memory-search-decimal', 'Decimal', ui2.rect(format_x, format_y, 78, 28),
			view.encoding == .decimal, ready),
		workspace_button('memory-search-float', 'Float', ui2.rect(format_x + 84, format_y, 55, 28),
			view.encoding == .float, ready),
		workspace_button('memory-search-double', 'Double', ui2.rect(format_x + 145, format_y, 68, 28),
			view.encoding == .double, ready),
		workspace_button('memory-search-regex', 'Regex', ui2.rect(format_x + 219, format_y, 64, 28),
			view.encoding == .regex, ready),
	]
	children << [
		memory_search_field(memory_search_pattern_id, pattern_hint, 'Byte pattern', view.pattern,
			ui2.rect(12, y + 36 + offset, width - if can_combine { 199 } else { 97 }, 32), ready),
		workspace_button('memory-search-run', 'Search', ui2.rect(width - 78, y + 36 + offset, 66, 32), true,
			can_search),
		view.pattern_preview(ui2.rect(12, y + 72 + offset, width - 24, memory_search_preview_height - 4)),
	]
	if can_combine {
		children << workspace_button('memory-search-combine', 'Combine…',
			ui2.rect(width - 180, y + 36 + offset, 96, 32), show_combine, ready)
	}
	if show_combine {
		children << memory_search_combine_actions(width, preview_bottom, menu_columns, can_search)
	}
	if view.selection_scope.len > 1 {
		children << ui2.Element{
			...label('${view.selection_scope.len} selected address ranges', 12, range_y,
				width - 24, 51, 12, muted, false)
			tooltip: view.selection_scope.map('${memory_location(it.start, it.file)}–0x${it.end - 1:x}').join('\n')
		}
	} else {
		only_file := view.file_bytes && !view.loaded_blocks
		hint := if view.file_bytes { 'Optional · file:0x… for offsets' } else { 'Optional' }
		children << [
			label(if only_file { 'Start file offset' } else { 'Start address' }, 12, range_y, range_width, 19, 12, muted, false),
			label(if only_file { 'End file offset (exclusive)' } else { 'End address (exclusive)' },
				19 + range_width, range_y, range_width, 19, 12, muted, false),
			memory_search_field(memory_search_start_id, hint, 'Start address', start,
				ui2.rect(12, range_y + 22, range_width, 29), ready && !selection_only),
			memory_search_field(memory_search_end_id, hint, 'Exclusive end address', end,
				ui2.rect(19 + range_width, range_y + 22, range_width, 29), ready && !selection_only),
		]
	}
	return children, range_y + 59
}

fn memory_search_combine_actions(width f64, y f64, columns int, enabled bool) []ui2.Element {
	button_width := math.min(114, (width - 24 - f64(columns - 1) * 6) / f64(columns))
	titles := ['Union', 'Intersection', 'Symmetric Diff', 'Current Only', 'New Only']
	actions := ['add', 'intersect', 'xor', 'current', 'new']
	hints := ['Keep matches from either search.', 'Keep only addresses found by both searches.',
		'Keep addresses found by exactly one search.', 'Keep current matches the new search missed.',
		'Keep new matches that are absent from the current results.']
	mut buttons := []ui2.Element{cap: titles.len}
	for i, title in titles {
		buttons << ui2.Element{
			...workspace_button('memory-search-combine:${actions[i]}', title,
				ui2.rect(12 + f64(i % columns) * (button_width + 6), y + f64(i / columns) * 34,
					button_width, 28), false, enabled)
			tooltip: hints[i]
		}
	}
	return buttons
}

fn (app &Workbench) memory_search_options(width f64, y f64, ready bool) ([]ui2.Element, f64) {
	view := &app.memory_search
	narrow := width < memory_search_narrow_width
	selection_only := view.selection_scope.len > 0
	selection_height := if narrow { 34.0 } else { 0.0 }
	stack_auto_selection := width < 630
	auto_selection_y := y + selection_height + if stack_auto_selection { 34.0 } else { 0.0 }
	auto_selection_x := if stack_auto_selection { 12.0 } else { 392.0 }
	stack_selection_seed := width < auto_selection_x + 492
	selection_seed_y := auto_selection_y + if stack_selection_seed { 34.0 } else { 0.0 }
	stack_limit := width < 1095
	limit_x := if stack_limit { 12.0 } else { 878.0 }
	limit_y := selection_seed_y + if stack_limit { 34.0 } else { 0.0 }
	options_y := limit_y + 35
	filter_y := limit_y + 40 + memory_search_options_height(view.encoding)
	filter_height := if narrow { 69.0 } else { 35.0 }
	regions_y := filter_y + filter_height
	stack_highlights := width < 503
	highlight_y := regions_y + if stack_highlights { 34.0 } else { 0.0 }
	stack_navigation := width < 733
	navigation_y := highlight_y + if stack_navigation { 34.0 } else { 0.0 }
	mut children := [
		label('Alignment (bytes)', 12, y, 115, 28, 12, muted, false),
		memory_search_field(memory_search_alignment_id, '1', 'Byte alignment', view.alignment,
			ui2.rect(128, y, 100, 28), ready),
		diff_option('memory-search-selection-only', 'Selection only', selection_only,
			ui2.rect(if narrow { 12 } else { 241 }, y + selection_height, 145, 28),
			ready && (selection_only || app.memory.selected_ranges().len > 0)),
		ui2.Element{
			...diff_option('memory-search-auto-selection', 'Auto-restrict to selection', view.auto_selection,
				ui2.rect(auto_selection_x, auto_selection_y, 226, 28), ready)
			tooltip: 'Use the active range when opening Search Memory from Memory'
		},
		ui2.Element{
			...diff_option('memory-search-fill-from-selection', 'Fill pattern from selection', view.seed_from_range,
				ui2.rect(if stack_selection_seed { 12 } else { auto_selection_x + 232 }, selection_seed_y,
					248, 28), ready)
			tooltip: 'Fill an empty pattern with up to nine contiguous selected bytes when opening Search Memory'
		},
		label('Match limit', limit_x, limit_y, 78, 28, 12, muted, false),
		ui2.Element{
			...memory_search_field(memory_search_match_limit_id, 'Unlimited', 'Match limit', view.match_limit,
				ui2.rect(limit_x + 82, limit_y, 112, 28), ready)
			tooltip: 'Set the maximum matches from each bulk search. Leave blank to search all matches.'
		},
		diff_option('memory-search-instructions', 'Instructions', view.instructions,
			ui2.rect(12, filter_y, 111, 28), ready),
		diff_option('memory-search-defined', 'Defined data', view.defined_data,
			ui2.rect(128, filter_y, 119, 28), ready),
		diff_option('memory-search-undefined', 'Undefined data', view.undefined_data,
			ui2.rect(if narrow { 12 } else { 252 }, if narrow { filter_y + 34 } else { filter_y }, 133, 28), ready),
		diff_option('memory-search-loaded-blocks', 'Loaded blocks', view.loaded_blocks,
			ui2.rect(12, regions_y, 127, 28), ready),
		diff_option('memory-search-file-bytes', 'Unmapped file bytes', view.file_bytes,
			ui2.rect(145, regions_y, 166, 28), ready),
		diff_option('memory-search-highlight-matches', 'Highlight matches', view.show_highlights,
			ui2.rect(if stack_highlights { 12 } else { 317 }, highlight_y, 172, 28), app.format != ''),
		diff_option('memory-search-single-click', 'Open results on single click', !view.navigation.double_click,
			ui2.rect(if stack_navigation { 12 } else { 495 }, navigation_y, 226, 28), ready),
	]
	if view.encoding.text() {
		children << [
			workspace_button('memory-search-ascii', 'ASCII', ui2.rect(12, options_y, 50, 28),
				view.encoding == .ascii, ready),
			workspace_button('memory-search-utf8', 'UTF-8', ui2.rect(66, options_y, 54, 28),
				view.encoding == .utf8, ready),
			workspace_button('memory-search-utf16le', 'UTF-16LE', ui2.rect(124, options_y, 76, 28),
				view.encoding == .utf16le, ready),
			workspace_button('memory-search-utf16be', 'UTF-16BE', ui2.rect(204, options_y, 76, 28),
				view.encoding == .utf16be, ready),
			diff_option('memory-search-ignore-case', 'Ignore case', view.ignore_case,
				ui2.rect(12, options_y + 35, 118, 28), ready),
			diff_option('memory-search-escape-sequences', 'Escape sequences', view.escape_sequences,
				ui2.rect(134, options_y + 35, 138, 28), ready),
		]
	}
	if view.encoding.numeric() || view.encoding == .hex {
		order := view.selected_byte_order()
		children << workspace_button('memory-search-little', 'Little endian', ui2.rect(12, options_y, 102, 28),
			order == 'little', ready)
		children << workspace_button('memory-search-big', 'Big endian', ui2.rect(120, options_y, 94, 28),
			order == 'big', ready)
	}
	if view.encoding == .decimal {
		width_button := if narrow { 40.0 } else { 42.0 }
		gap := if narrow { 2.0 } else { 4.0 }
		for index, bits in [8, 16, 32, 64] {
			children << workspace_button('memory-search-width:${bits}', '${bits}-bit',
				ui2.rect(12 + (width_button + gap) * index, options_y + 35, width_button, 28),
				view.width == bits, ready)
		}
		children << diff_option('memory-search-unsigned', 'Unsigned', view.unsigned,
			ui2.rect(if narrow { 182 } else { 198 }, options_y + 35, 100, 28), ready)
	}
	return children, navigation_y + 35
}

fn (view &MemorySearchView) find_controls(width f64, y f64, ready bool) ([]ui2.Element, f64) {
	narrow := width < memory_search_narrow_width
	find_buttons_y := y + if narrow { 34.0 } else { 0.0 }
	find_buttons_x := if narrow { 12.0 } else { width - 223 }
	find_width := if narrow { width - 112 } else { width - 329 }
	can_find := ready && view.pattern != '' && view.has_search_scope() && view.find_from.trim_space() != ''
	children := [
		label('Find from', 12, y, 84, 28, 12, muted, false),
		memory_search_field(memory_search_find_from_id, 'Address', 'Find from address', view.find_from,
			ui2.rect(100, y, find_width, 28), ready),
		workspace_button('memory-search-find-previous', 'Find Previous',
			ui2.rect(find_buttons_x, find_buttons_y, 112, 28), false, can_find),
		workspace_button('memory-search-find-next', 'Find Next',
			ui2.rect(find_buttons_x + 118, find_buttons_y, 93, 28), false, can_find),
	]
	return children, find_buttons_y + 35
}

fn (mut app Workbench) memory_search_results(width f64, height f64, status_y f64, ready bool) []ui2.Element {
	mut view := &app.memory_search
	count := view.result.matches.len
	matches := view.visible_matches()
	visible_count := matches.len
	has_bulk := view.has_bulk_results()
	has_pager := has_bulk && !view.table.active()
	show_results := view.show_match_table()
	stack_actions := show_results && width < memory_search_actions_width
	action_y := status_y + if stack_actions { 31.0 } else { 0.0 }
	stack_pager := show_results && has_pager && width < memory_search_pager_width
	pager_y := action_y + if stack_pager { 31.0 } else { 0.0 }
	stack_output := show_results && width < memory_search_output_width
	filter_y := pager_y + 32 + if stack_output { 31.0 } else { 0.0 }
	note := if view.merge.operation != .replace {
		if view.merge.cancelled {
			'Cancelling search combination…'
		} else {
			'Combining searches…'
		}
	} else if view.table.loading {
		if !view.table.load_requested() {
			'Cancelling result loading…'
		} else if view.table.export_path != '' {
			'Loading all results for export…'
		} else if view.table.select_pending {
			'Loading all matches for selection…'
		} else if view.table.refresh_pending {
			if view.scan.target == '' {
				'Loading all matches for refresh…'
			} else {
				'Loading all matches for comparison…'
			}
		} else {
			'Loading all search results…'
		}
	} else if view.scan.reading {
		if view.scan.target == '' {
			'Reading match bytes from disk…'
		} else {
			'Comparing match bytes…'
		}
	} else if view.busy {
		'Searching mapped bytes…'
	} else if view.show_recent {
		'Recent searches'
	} else if view.table.filter_error != '' {
		view.table.filter_error
	} else if view.selected_matches.len > 0 {
		'${view.selected_matches.len} selected'
	} else if view.scan.note != '' {
		view.scan.note
	} else if view.note != '' {
		view.note
	} else if view.table.active() && view.table.has_filter() {
		'${visible_count} filtered ${if visible_count == 1 { 'match' } else { 'matches' }}'
	} else if view.table.active() && view.table.column != .search_order {
		'${visible_count} sorted ${if visible_count == 1 { 'match' } else { 'matches' }}'
	} else if view.table.active() {
		'${visible_count} ${if visible_count == 1 { 'match' } else { 'matches' }}'
	} else if app.format == '' {
		app.status
	} else if !view.has_code_types() {
		'Select at least one code type to search.'
	} else if !view.loaded_blocks && !view.file_bytes {
		'Select at least one memory region to search.'
	} else if (has_bulk || view.removed_matches.len > 0) && visible_count == 0 {
		'No visible matches on this page.'
	} else if (view.removed_matches.len > 0 || view.find_order.len > 0) && visible_count > 0 {
		'${visible_count} visible ${if visible_count == 1 { 'match' } else { 'matches' }}'
	} else if count > 0 {
		'${view.previous.len * memory_search_page_size + 1}–${view.previous.len * memory_search_page_size + count} matches'
	} else if view.selection_scope.len > 0 {
		'Searching is limited to the selected bytes.'
	} else if view.hide_search {
		''
	} else {
		'Leave addresses blank to search all mapped ranges.'
	}
	mut children := []ui2.Element{}
	settings_y := filter_y + if show_results {
		memory_result_filter_controls_height(width)
	} else {
		0.0
	}
	rules_y := settings_y + view.match_filter_settings_height(width)
	columns_y := rules_y + view.column_filter_height(width)
	open_y := columns_y + view.match_column_options_height(width)
	scan_y := open_y + view.match_open_height()
	list_y := scan_y + view.match_scan_height(width)
	list_frame := ui2.rect(12, list_y, width - 24, math.max(height - list_y - 12, 1))
	if view.show_recent {
		children << view.recent_searches(list_frame)
	} else if show_results {
		address := view.focused_match()
		has_matches := view.has_selectable_matches()
		remove_x := width - if has_pager && !stack_pager { 268 } else { 144 }
		children << workspace_button('memory-search-make-selection', 'Select in Memory',
			ui2.rect(remove_x - 130, action_y, 124, 26), false, ready && view.selected_matches.len > 0)
		if view.merge.operation != .replace {
			children << workspace_button('memory-search-combine-cancel', 'Cancel Combine',
				ui2.rect(remove_x, action_y, 132, 26), false, !view.merge.cancelled)
		} else {
			children << workspace_button('memory-search-remove-selected', 'Remove selected',
				ui2.rect(remove_x, action_y, 132, 26), false, ready && view.selected_matches.len > 0)
		}
		if has_pager {
			children << workspace_button('memory-search-prev', 'Previous', ui2.rect(width - 132, pager_y, 66, 26),
				false, ready && view.previous.len > 0)
			children << workspace_button('memory-search-next', 'Next', ui2.rect(width - 60, pager_y, 48, 26),
				false, ready && view.result.next != '')
		}
		export_x := if stack_output { width - 116 } else { remove_x - 242 }
		button_y := if stack_output { pager_y + 31 } else { action_y }
		children << [
			ui2.Element{
				...workspace_button('memory-search-copy-rows', 'Copy rows', ui2.rect(export_x - 97,
					button_y, 91, 26), false, ready && (view.selected_matches.len > 0 || address != '') && ui2.clipboard_supported())
				tooltip: 'Copy checked rows or the focused row as tab-separated text'
			},
			ui2.Element{
				...workspace_button('memory-search-export-csv', 'Export CSV…', ui2.rect(export_x, button_y, 104, 26),
					false, ready && has_matches && ui2.file_dialog_supported())
				tooltip: 'Export checked rows, or all results when none are checked'
			},
		]
		children << view.match_filter_controls(width, filter_y, ready || view.table.loading)
		if view.show_filter_menu {
			children << view.match_filter_settings(width, settings_y, ready)
		}
		if view.column_filter.open {
			children << view.memory_column_filter_panel(width, rules_y, ready)
		}
		if view.show_columns {
			children << view.match_column_options(width, columns_y, ready)
		}
		children << [
			workspace_button('memory-search-open-match', 'Open Match', ui2.rect(12, open_y, 99, 28),
				false, ready && address != ''),
			ui2.Element{
				...workspace_button('memory-search-check-all-matches', 'Select All', ui2.rect(117, open_y, 76, 28),
					false, ready && has_matches)
				tooltip: 'Check every match in the current results, including on other pages'
			},
			ui2.Element{
				...workspace_button('memory-search-refresh', 'Refresh', ui2.rect(199, open_y, 70, 28),
					false, ready && has_matches)
				tooltip: 'Read current match bytes from the executable on disk'
			},
			workspace_button('memory-search-scan-panel', 'Scan…', ui2.rect(275, open_y, 63, 28),
				view.scan.open, ready),
		]
		if width >= 455 {
			children << label(if address == '' {
				'↑/↓ select a match'
			} else {
				'${address} · Return opens · Space checks'
			}, 346, open_y, width - 358, 28, 12, muted, false)
		}
		if view.scan.open {
			children << view.match_scan_controls(width, scan_y, ready && has_matches)
		}
		children << view.match_list(list_frame, matches)
	}
	reserved := if show_results && !stack_actions {
		if has_pager { 632 } else { 508 }
	} else {
		24
	}
	status := if view.limit_reached && !view.show_recent {
		'Match limit reached · ${note}'
	} else {
		note
	}
	children << ui2.Element{
		...label(status, 12, status_y, width - reserved, 26, 12, muted, false)
		tooltip: if view.limit_reached || view.scan.note != '' {
			status
		} else {
			view.table.filter_error
		}
	}
	return children
}

fn (view &MemorySearchView) match_scan_height(width f64) f64 {
	if !view.scan.open || !view.show_match_table() { return 0 }
	return if width < 570 { 93.0 } else { 60.0 }
}

fn (view &MemorySearchView) match_scan_controls(width f64, y f64, enabled bool) []ui2.Element {
	mut children := []ui2.Element{}
	modes := [MemoryScanMode.unchanged, .changed, .increased, .decreased]
	titles := ['Unchanged', 'Changed', 'Increased', 'Decreased']
	for i, mode in modes {
		children << workspace_button('memory-search-scan-${mode}', titles[i],
			ui2.rect(12 + f64(i) * 81, y, 78, 27), view.scan.mode == mode, enabled)
	}
	button_y := y + if width < 570 { 33.0 } else { 0.0 }
	children << workspace_button('memory-search-compare', 'Compare to…',
		ui2.rect(width - 227, button_y, 109, 27), false, enabled && ui2.file_dialog_supported())
	children << workspace_button('memory-search-scan', 'Scan Values',
		ui2.rect(width - 112, button_y, 100, 27), false, enabled)
	children << ui2.Element{
		...label('Scans reread the file on disk. Memory and Code show the analysis snapshot.',
			12, button_y + 29, width - 24, 25, 12, muted, false)
		tooltip: 'Each scan compares against the most recent successful read.'
	}
	return children
}

fn (view &MemorySearchView) match_open_height() f64 {
	return if view.show_match_table() {
		memory_search_open_match_height
	} else {
		0.0
	}
}

fn memory_result_filter_controls_height(width f64) f64 {
	return memory_search_filter_height + if width < memory_search_filter_settings_width {
		34.0
	} else {
		0.0
	}
}

fn (view &MemorySearchView) match_filter_controls(width f64, y f64, enabled bool) []ui2.Element {
	button_width := if view.table.loading { 106.0 } else { 71.0 }
	action := if view.table.loading {
		'memory-search-cancel-table-load'
	} else {
		'memory-search-clear-filter'
	}
	title := if view.table.loading { 'Cancel Loading' } else { 'Clear Filter' }
	button_x := width - button_width - 102
	stack := width < memory_search_filter_settings_width
	settings_x := if stack { 12.0 } else { button_x - 232 }
	settings_y := if stack { y + 34 } else { y }
	text_end := if stack { button_x } else { settings_x }
	hint := if view.filter_options.mode == .regex {
		'Filter results with regex'
	} else if view.filter_options.terms != .single {
		'Comma-separated filter terms'
	} else {
		'Filter results'
	}
	return [
		ui2.Element{
			...ui2.text_field_with_change(memory_search_filter_id, hint, view.table.text,
				ui2.rect(12, y, text_end - 18, 28), ui2.BoxStyle{ bg: header_bg, radius: 5 },
				ui2.TextStyle{ color: text_fg, size: 13 }, ui2.keyboard_default)
			enabled:             enabled && view.table.export_path == '' && !view.table.select_pending && !view.table.refresh_pending
			autocorrect:         false
			accessibility_label: 'Filter results'
			tooltip:             'Filter all results by address, bytes, value, label, or code unit'
		},
		workspace_button(action, title, ui2.rect(button_x, y, button_width, 28),
			false, enabled && if view.table.loading {
				view.table.load_requested()
			} else {
				view.table.text != ''
			}),
		workspace_button('memory-search-columns', 'Columns…', ui2.rect(width - 96, y, 84, 28),
			view.show_columns, enabled && !view.busy),
		workspace_button('memory-search-filter-options', 'Filter Options', ui2.rect(settings_x, settings_y,
			110, 28), view.show_filter_menu, enabled && !view.busy),
		workspace_button('memory-search-rule-panel', 'Column Filters', ui2.rect(settings_x + 116, settings_y,
			110, 28), view.column_filter.open || view.table.rules.len > 0, enabled && !view.busy),
	]
}

fn (view &MemorySearchView) match_filter_settings_height(width f64) f64 {
	if !view.show_filter_menu || !view.show_match_table() { return 0 }
	return if width < 370 { 138.0 } else { 106.0 }
}

fn (view &MemorySearchView) match_filter_settings(width f64, y f64, enabled bool) ui2.Element {
	narrow := width < 370
	options := view.filter_options
	mode_bottom := if narrow { 68.0 } else { 36.0 }
	mut children := []ui2.Element{}
	button_x := if narrow { [10.0, 92, 10, 92] } else { [10.0, 92, 193, 257] }
	button_width := [76.0, 95, 58, 64]
	for i, mode in [MemoryResultFilterMode.contains, .starts_with, .exact, .regex] {
		children << ui2.Element{
			...workspace_button('memory-search-filter-mode:${mode}', mode.title(),
				ui2.rect(button_x[i], if narrow && i >= 2 { 36.0 } else { 4.0 }, button_width[i], 26),
				options.mode == mode, enabled)
			accessibility_label: 'Filter mode ${mode.title()}'
		}
	}
	children << [
		diff_option('memory-search-filter-case', 'Case sensitive', options.case_sensitive,
			ui2.rect(10, mode_bottom, 120, 26), enabled),
		diff_option('memory-search-filter-invert', 'Invert filter', options.inverted,
			ui2.rect(136, mode_bottom, 102, 26), enabled),
	]
	terms_y := mode_bottom + 32
	terms_enabled := enabled && options.mode != .regex
	for i, terms in [MemoryResultFilterTerms.single, .all, .any] {
		title := ['Single term', 'All terms', 'Any term'][i]
		children << ui2.Element{
			...workspace_button('memory-search-filter-terms:${terms}', title,
				ui2.rect(10 + f64(i) * 80, terms_y, 76, 26), options.mode != .regex && options.terms == terms,
				terms_enabled)
			tooltip: if terms == .single {
				'Use the whole filter as one term'
			} else {
				'Separate terms with commas'
			}
		}
	}
	return ui2.view('', ui2.rect(12, y, width - 24, view.match_filter_settings_height(width) - 6),
		ui2.BoxStyle{ bg: workspace_bg, radius: 5 }, children)
}

fn memory_search_column_option_count(width f64) int {
	return if width >= 754 {
		3
	} else if width >= 512 {
		2
	} else {
		1
	}
}

fn (view &MemorySearchView) match_column_options_height(width f64) f64 {
	if !view.show_columns || !view.show_match_table() { return 0 }
	columns := memory_search_column_option_count(width)
	rows := (memory_search_column_order.len + columns - 1) / columns
	return 39 + f64(rows) * memory_search_column_option_height
}

fn (view &MemorySearchView) match_column_options(width f64, y f64, enabled bool) ui2.Element {
	columns := memory_search_column_option_count(width)
	item_width := math.min((width - 44) / f64(columns), 252)
	mut children := [
		label('Result columns', 10, 4, width - 188, 25, 13, text_fg, true),
		workspace_button('memory-search-reset-columns', 'Reset Columns', ui2.rect(width - 145, 4, 112, 25),
			false, enabled && (view.columns.hidden.len > 0 || view.columns.ordered() != memory_search_column_order)),
	]
	visible_count := view.columns.visible().len
	order := view.columns.ordered()
	for index, column in order {
		x := 10 + f64(index % columns) * item_width
		row_y := 34 + f64(index / columns) * memory_search_column_option_height
		visible := column !in view.columns.hidden
		title := column.title()
		children << [
			diff_option('memory-search-column-toggle:${column}', title, visible,
				ui2.rect(x, row_y, 114, 26), enabled && (!visible || visible_count > 1)),
			ui2.Element{
				...workspace_button('memory-search-column-earlier:${column}', '←',
					ui2.rect(x + 119, row_y, 29, 26), false, enabled && index > 0)
				accessibility_label: 'Move ${title} earlier'
				tooltip:             'Move ${title} earlier'
			},
			ui2.Element{
				...workspace_button('memory-search-column-later:${column}', '→',
					ui2.rect(x + 153, row_y, 29, 26), false, enabled && index + 1 < order.len)
				accessibility_label: 'Move ${title} later'
				tooltip:             'Move ${title} later'
			},
		]
	}
	return ui2.view('', ui2.rect(12, y, width - 24, view.match_column_options_height(width) - 6),
		ui2.BoxStyle{ bg: workspace_bg, radius: 5 }, children)
}
