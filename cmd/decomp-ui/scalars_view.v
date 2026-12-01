module main

import math
import ui2

fn scalar_field(id string, title string, value string, frame ui2.Rect, ready bool) ui2.Element {
	return ui2.Element{
		...ui2.text_field_with_change_and_submit(id, 'scalar-search', '', value, frame,
			ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
			ui2.keyboard_default)
		enabled:             ready
		autocorrect:         false
		accessibility_label: title
	}
}

fn (view &ScalarSearchView) scalar_results(frame ui2.Rect) ui2.Element {
	item_height := 58.0
	row_width := frame.width - if f64(view.result.matches.len) * item_height > frame.height {
		18
	} else {
		0
	}
	mut rows := []ui2.Element{cap: view.result.matches.len}
	for index, hit in view.result.matches {
		is_data := hit.data_address != ''
		location := if is_data {
			'${hit.address}  ·  Defined data'
		} else {
			'${hit.address}  ·  ${hit.function_name}'
		}
		decimal := if view.signed { hit.signed } else { hit.unsigned }
		value := if is_data {
			'${hit.hex}  ·  ${decimal}  ·  ${hit.width}-bit'
		} else {
			'${hit.hex}  ·  ${decimal}  ·  ${hit.width}-bit ${hit.kind}  ·  Operand ${hit.operand + 1}'
		}
		body_width := if is_data { row_width } else { row_width - 59 }
		mut actions := [
			ui2.Element{
				...ui2.button_view('scalar-hit:${index}', ui2.rect(0, 0, body_width, item_height),
					ui2.BoxStyle{ bg: if index % 2 == 0 { workspace_bg } else { panel_bg } }, [
						label(location, 9, 0, body_width - 18, 18, 11, accent, true),
						label(hit.text, 9, 17, body_width - 18, 21, 13, text_fg, false),
						label(value, 9, 37, body_width - 18, 19, 11, muted, false),
					])
				enabled:             !view.busy
				accessibility_label: '${hit.address}, ${hit.text}, ${value}'
				tooltip:             hit.text
			},
		]
		if !is_data {
			actions << workspace_button('scalar-info:${index}', 'Info',
				ui2.rect(row_width - 53, 15, 46, 27), false, !view.busy)
		}
		rows << panel(ui2.rect(0, f64(index) * item_height, row_width, item_height), actions)
	}
	return ui2.scroll_persistent(scalar_rows_id, frame, workspace_bg, rows)
}

fn (app &Workbench) scalar_search_panel(frame ui2.Rect) ui2.Element {
	narrow := frame.width < 480
	minimum := if narrow { 390.0 } else { 316.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('scalar-panel-scroll', frame, workspace_bg, .vertical_only, [
			app.scalar_search_contents(ui2.rect(0, 0, frame.width, minimum), narrow),
		])
	}
	return app.scalar_search_contents(frame, narrow)
}

fn (app &Workbench) scalar_search_contents(frame ui2.Rect, narrow bool) ui2.Element {
	view := &app.scalars
	ready := app.format != '' && !view.busy
	can_submit := ready && view.minimum.trim_space() != '' && (!view.function_only || app.selected >= 0)
	field_width := if narrow { frame.width - 96 } else { (frame.width - 102) / 2 }
	max_x := if narrow { 12.0 } else { 18 + field_width }
	max_y := if narrow { 110.0 } else { 55.0 }
	option_y := max_y + 39
	width_y := option_y + 32
	category_y := width_y + 32
	status_y := category_y + 37
	count := view.result.matches.len
	paged := view.result.total > scalar_page_size
	note := if view.busy {
		'Searching scalars…'
	} else if view.note != '' {
		view.note
	} else if count > 0 {
		scope := if view.function_address != '' { '  ·  ${view.function_address}' } else { '' }
		'${view.cursor + 1}–${view.cursor + count} of ${view.result.total}${scope}'
	} else {
		'Enter a decimal or hexadecimal (0x…) value.'
	}
	mut children := [
		label('Scalar Search', 12, 6, frame.width - 24, 27, 15, text_fg, true),
		label('Exact value or minimum', 12, 35, field_width, 19, 12, muted, false),
		scalar_field(scalar_min_id, 'Exact value or minimum', view.minimum, ui2.rect(12, 55, field_width, 32), ready),
		label('Maximum (optional)', max_x, max_y - 20, field_width, 19, 12, muted, false),
		scalar_field(scalar_max_id, 'Maximum (optional)', view.maximum, ui2.rect(max_x, max_y, field_width, 32), ready),
		workspace_button('scalar-search', 'Search', ui2.rect(frame.width - 78, max_y, 66, 32), true,
			can_submit),
		workspace_button('scalar-unsigned', 'Unsigned', ui2.rect(12, option_y, 76, 26), !view.signed, ready),
		workspace_button('scalar-signed', 'Signed', ui2.rect(93, option_y, 61, 26), view.signed, ready),
		diff_option('scalar-function', 'Current function', view.function_only, ui2.rect(164, option_y, 134, 26),
			ready && view.category != 'data' && (app.selected >= 0 || view.function_only)),
		workspace_button('scalar-category:', 'All', ui2.rect(12, category_y, 39, 26),
			view.category == '', ready),
		workspace_button('scalar-category:instructions', 'Instructions', ui2.rect(56, category_y, 88, 26),
			view.category == 'instructions', ready),
		workspace_button('scalar-category:data', 'Defined data', ui2.rect(149, category_y, 90, 26),
			view.category == 'data', ready),
	]
	mut x := 12.0
	for bits in [0, 8, 16, 32, 64] {
		title := if bits == 0 { 'Any width' } else { '${bits}-bit' }
		button_width := if bits == 0 { 72.0 } else { 50.0 }
		children << workspace_button('scalar-width:${bits}', title, ui2.rect(x, width_y, button_width, 26),
			view.width == bits, ready)
		x += button_width + 5
	}
	if paged {
		children << workspace_button('scalar-previous', 'Previous', ui2.rect(frame.width - 132, status_y, 66, 26),
			false, ready && view.cursor > 0)
		children << workspace_button('scalar-next', 'Next', ui2.rect(frame.width - 60, status_y, 48, 26),
			false, ready && view.cursor + count < view.result.total)
	}
	children << label(note, 12, status_y, frame.width - if paged { 152 } else { 24 }, 26, 12, muted, false)
	if count > 0 {
		list_y := status_y + 32
		children << view.scalar_results(ui2.rect(12, list_y, frame.width - 24, math.max(frame.height - list_y - 12, 1)))
	}
	return panel(frame, children)
}
