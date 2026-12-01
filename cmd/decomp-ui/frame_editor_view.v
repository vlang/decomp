module main

import math
import ui2

fn (slot ServiceFrameSlot) location() string {
	base := if slot.base == 0 {
		'Entry SP'
	} else if slot.base < 0 {
		'Mixed stack base'
	} else {
		'Aligned base ${slot.base}'
	}
	offset := if slot.offset.starts_with('-') { slot.offset } else { '+${slot.offset}' }
	return '${base} ${offset}'
}

fn (slot ServiceFrameSlot) details() string {
	area := if slot.outgoing { 'outgoing argument' } else { slot.area.replace('_', ' ') }
	return '${slot.size} bytes  ·  ${area}  ·  ${slot.kind}'
}

fn (app &Workbench) frame_row(index int, frame ui2.Rect) ui2.Element {
	slot := app.frame_slots[index]
	active := slot.key() == app.annotations.frame.key
	title := if slot.name == '' { slot.location() } else { '${slot.name}  ·  ${slot.location()}' }
	return ui2.Element{
		...ui2.button_view('annotation-frame-row:${index}', frame, ui2.BoxStyle{
			bg: if active { selected_bg } else { header_bg }
		}, [
			label(title, 10, 3, frame.width - 20, 21, 13, text_fg, active),
			label(slot.details(), 10, 26, frame.width - 20, 17, 11, muted, false),
		])
		accessibility_label: title
		enabled:             !app.annotations.busy
	}
}

fn (mut app Workbench) frame_list(frame ui2.Rect) ui2.Element {
	layout := ui2.virtual_list_fixed(app.frame_slots.len, frame_row_height, 0) or { panic(err) }
	app.annotations.frame.viewport = frame.height
	app.annotations.frame.visible = layout.range(frame.height, app.annotations.frame.scroll, 3)
	return ui2.virtual_list(
		id:                  frame_list_id
		frame:               frame
		layout:              layout
		offset:              app.annotations.frame.scroll
		theme:               ui2.ComponentTheme{ background: header_bg }
		accessibility_label: 'Recovered stack slots'
		item:                fn [app] (index int, row ui2.Rect) ui2.Element {
			return app.frame_row(index, row)
		}
	) or { panic(err) }
}

fn (mut app Workbench) frame_controls(frame ui2.Rect, y f64) []ui2.Element {
	width := frame.width - 28
	slot := app.selected_frame_slot() or {
		message := if app.requested != '' {
			'Analyzing the stack frame…'
		} else if app.code_note != '' {
			app.code_note
		} else {
			'No stack slots were recovered for this function.'
		}
		return [code_panel_note('frame-status', message, ui2.rect(14, y, width, 80), 13)]
	}
	stacked := width < 570
	list_width := if stacked { width } else { math.min(410, width * 0.42) }
	list_height := if stacked {
		math.min(116, f64(app.frame_slots.len) * frame_row_height)
	} else {
		math.max(frame_row_height, frame.height - y - 14)
	}
	mut children := [app.frame_list(ui2.rect(14, y, list_width, list_height))]
	x := if stacked { 14.0 } else { 26 + list_width }
	row_y := if stacked { y + list_height + 10 } else { y }
	inspector_width := frame.width - x - 14
	children << label(slot.location(), x, row_y, inspector_width, 24, 14, text_fg, true)
	children << label(slot.details(), x, row_y + 25, inspector_width, 20, 12, muted, false)
	if !slot.can_rename {
		children << code_panel_note('frame-status', 'Local slots whose addresses remain in Code support name overrides.',
			ui2.rect(x, row_y + 57, inspector_width, 65), 13)
		return children
	}
	ready := app.frame_name_ready(slot)
	children << label('Stack slot name override', x, row_y + 54, inspector_width, 22, 13,
		text_fg, true)
	children << ui2.Element{
		...ui2.text_field_with_change(frame_name_id, 'Enter a name', app.annotations.frame.name,
			ui2.rect(x, row_y + 79, inspector_width, 32), ui2.BoxStyle{ bg: header_bg, radius: 5 },
			ui2.TextStyle{ color: text_fg, size: 14 }, ui2.keyboard_default)
		accessibility_label: 'Stack slot name override'
		enabled:             ready
		autocorrect:         false
	}
	changed := slot.name_override != app.annotations.frame.name.trim_space()
	children << workspace_button('annotation-frame-save', 'Save Name', ui2.rect(x, row_y + 123,
		106, 32), true, ready && changed)
	if inspector_width >= 340 {
		children << label('An empty name clears the override.', x + 119, row_y + 123,
			inspector_width - 119, 32, 12, muted, false)
	}
	message := if app.annotations.error == '' {
		app.annotations.note
	} else {
		app.annotations.error
	}
	if message != '' {
		children << code_panel_note('frame-save-result', message, ui2.rect(x, row_y + 162,
			inspector_width, math.max(24, frame.height - row_y - 170)), 13)
	}
	return children
}
