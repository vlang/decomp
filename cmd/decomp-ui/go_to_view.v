module main

import math
import ui2

const go_to_row_height = 43.0

fn (app &Workbench) go_to_dialog(frame ui2.Rect) ui2.Element {
	view := &app.go_to
	width := math.max(270, math.min(560, frame.width - 28))
	if view.nearby { return app.nearby_dialog(frame, width) }
	narrow := width < 365
	extra_height := if narrow { 29.0 } else { 0.0 }
	list_top := 156 + extra_height
	row_count := if view.show_recent { app.go_to_recent.len } else { view.results.matches.len }
	list_height := math.min(math.max(0, frame.height - 205 - extra_height),
		math.min(258, f64(row_count) * go_to_row_height))
	height := list_top + 14 + list_height
	note := if view.show_recent {
		'Recent queries for this binary'
	} else if view.pending {
		'Finding location…'
	} else if view.note != '' {
		view.note
	} else {
		'ns::**::run*  ·  +20  ·  file(0x1000)'
	}
	mut children := [
		label('Go To', 16, 9, width - 210, 29, 17, text_fg, true),
		workspace_button('go-to-units', 'Next/Previous…', ui2.rect(width - 201, 11, 110, 27),
			false, !view.pending),
		workspace_button('go-to-close', 'Cancel', ui2.rect(width - 85, 11, 69, 27), false, true),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(go_to_input_id, 'go-to-submit',
				'Address, symbol, expression, or file offset', view.query, ui2.rect(16, 50, width - 101, 34),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 14 }, ui2.keyboard_default)
			accessibility_label: 'Address or symbol'
			autocorrect:         false
		},
		ui2.Element{
			...workspace_button('go-to-submit', 'Go', ui2.rect(width - 75, 50, 59, 34), true,
				!view.pending && view.query.trim_space() != '')
			accessibility_label: 'Go to location'
		},
		diff_option('go-to-ignore-case', 'Ignore case', view.ignore_case,
			ui2.rect(16, 92, 118, 28), !view.pending),
		diff_option('go-to-dynamic-labels', 'Dynamic labels', view.dynamic_labels,
			ui2.rect(if narrow { 16 } else { 140 }, if narrow { 121 } else { 92 }, 130, 28), !view.pending),
		workspace_button('go-to-recent', 'Recent', ui2.rect(width - 90, 92, 74, 27),
			view.show_recent, !view.pending && app.go_to_recent.len > 0),
		code_panel_note('go-to-status', note, ui2.rect(16, list_top - 30, width - 32, 30), 13),
	]
	if view.show_recent {
		children << app.go_to_recent_rows(ui2.rect(16, list_top, width - 32, list_height))
	} else if view.results.matches.len > 0 {
		mut rows := []ui2.Element{cap: view.results.matches.len}
		for index, location in view.results.matches {
			kind := if location.function_address == '' { 'Memory' } else { 'Code' }
			caption := if location.name == '' {
				location.address
			} else {
				'${location.name}  ·  ${location.address}'
			}
			rows << ui2.Element{
				...ui2.button_view('go-to-match:${index}', ui2.rect(0, f64(index) * go_to_row_height,
					width - 32, go_to_row_height), ui2.BoxStyle{
					bg: if index == view.selected { selected_bg } else { header_bg }
				}, [
					label(caption, 9, 3, width - 54, 21, 13, text_fg, index == view.selected),
					label(kind, 9, 24, width - 54, 16, 11, muted, false),
				])
				accessibility_label: '${caption}, ${kind}'
			}
		}
		children << ui2.scroll('go-to-results', ui2.rect(16, list_top, width - 32, list_height), header_bg, rows)
	}
	return go_to_modal(frame, width, height, children)
}

fn (app &Workbench) go_to_recent_rows(frame ui2.Rect) ui2.Element {
	mut rows := []ui2.Element{cap: app.go_to_recent.len}
	for index, entry in app.go_to_recent {
		case_mode := if entry.ignore_case { 'Ignore case' } else { 'Match case' }
		mode := if entry.dynamic_labels { '${case_mode}  ·  Dynamic labels' } else { case_mode }
		rows << ui2.Element{
			...ui2.button_view('go-to-recent:${index}', ui2.rect(0, f64(index) * go_to_row_height,
				frame.width, go_to_row_height), ui2.BoxStyle{ bg: header_bg }, [
				label(entry.text, 9, 3, frame.width - 22, 21, 13, text_fg, false),
				label(mode, 9, 24, frame.width - 22, 16, 11, muted, false),
			])
			accessibility_label: '${entry.text}, ${mode}'
		}
	}
	return ui2.scroll('go-to-recent-queries', frame, header_bg, rows)
}

fn (app &Workbench) nearby_dialog(frame ui2.Rect, width f64) ui2.Element {
	view := &app.go_to
	ready := !view.pending && view.query.trim_space() != ''
	note := if view.pending { 'Finding location…' } else { view.note }
	mut children := [
		label(if width < 330 { 'Navigate' } else { 'Next / Previous' },
			16, 9, width - 168, 29, 17, text_fg, true),
		workspace_button('go-to-address', 'Go To…', ui2.rect(width - 149, 11, 58, 27),
			false, !view.pending),
		workspace_button('go-to-close', 'Cancel', ui2.rect(width - 85, 11, 69, 27), false, true),
		label('Starting address', 16, 43, width - 32, 18, 12, muted, false),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(go_to_input_id, 'go-to-next',
				'Hex or decimal address', view.query, ui2.rect(16, 64, width - 32, 34),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 14 }, ui2.keyboard_default)
			enabled:             !view.pending
			accessibility_label: 'Starting address'
			autocorrect:         false
		},
		ui2.Element{
			...workspace_button('go-to-previous', 'Previous', ui2.rect(width - 171, 183, 78, 30),
				false, ready)
			accessibility_label: 'Previous matching location'
		},
		ui2.Element{
			...workspace_button('go-to-next', 'Next', ui2.rect(width - 86, 183, 70, 30), true, ready)
			accessibility_label: 'Next matching location'
		},
		code_panel_note('go-to-status', note, ui2.rect(16, 220, width - 32, 35), 13),
	]
	kinds := ['instruction', 'function', 'data', 'undefined', 'label', 'bookmark']
	titles := ['Instruction', 'Function', 'Data', 'Undefined', 'Label', 'Bookmark']
	button_width := (width - 44) / 3
	for index, kind in kinds {
		x := 16 + f64(index % 3) * (button_width + 6)
		y := 108 + f64(index / 3) * 33
		children << workspace_button('go-to-unit:${kind}', titles[index],
			ui2.rect(x, y, button_width, 28), view.unit_kind == kind, !view.pending)
	}
	return go_to_modal(frame, width, 264, children)
}

fn go_to_modal(frame ui2.Rect, width f64, height f64, children []ui2.Element) ui2.Element {
	return ui2.modal_view(
		id:                'go-to-dialog'
		frame:             frame
		open:              true
		dismiss_action_id: 'go-to-close'
		content_width:     width
		content_height:    height
		overlay_box:       ui2.BoxStyle{ bg: 0x000000, opacity: 0.50 }
		content_box:       ui2.BoxStyle{ transparent: true }
		content:           panel(ui2.rect(0, 0, width, height), children)
	) or { panic(err) }
}
