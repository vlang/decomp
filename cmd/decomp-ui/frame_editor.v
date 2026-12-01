module main

import ui2

const frame_name_id = 'frame-slot-name'
const frame_list_id = 'stack-frame-slots'
const frame_row_height = 48.0

struct ServiceFrameSlot {
	offset        string
	base          int
	size          int
	kind          string
	area          string
	outgoing      bool
	name          string
	name_override string
	can_rename    bool
}

struct FrameEditor {
mut:
	key      string
	name     string
	edited   bool
	scroll   f64
	viewport f64
	visible  ui2.VirtualListRange
}

fn (slot ServiceFrameSlot) key() string {
	return '${slot.base}:${slot.offset}:${slot.kind}'
}

fn (app &Workbench) selected_frame_slot() ?ServiceFrameSlot {
	for slot in app.frame_slots {
		if slot.key() == app.annotations.frame.key { return slot }
	}
	return none
}

fn (mut app Workbench) select_frame_slot(slot ServiceFrameSlot) {
	app.annotations.frame.key = slot.key()
	app.annotations.frame.name = slot.name_override
	app.annotations.frame.edited = false
}

fn (mut app Workbench) scroll_frame_slots() {
	state := &app.annotations.frame
	offset := ui2.scroll_offset(frame_list_id)
	app.annotations.frame.scroll = offset
	layout := ui2.virtual_list_fixed(app.frame_slots.len, frame_row_height, 0) or { return }
	next := layout.range(state.viewport, offset, 3)
	if next.start != state.visible.start || next.end != state.visible.end { ui2.request_refresh() }
}

fn (mut app Workbench) update_frame_rows(rows []ServiceFrameSlot) {
	app.frame_slots = rows
	if current := app.selected_frame_slot() {
		if !app.annotations.frame.edited { app.select_frame_slot(current) }
		return
	}
	app.annotations.frame = FrameEditor{}
	if rows.len == 0 { return }
	for row in rows {
		if row.can_rename {
			app.select_frame_slot(row)
			return
		}
	}
	app.select_frame_slot(rows[0])
}

fn (app &Workbench) frame_name_ready(slot ServiceFrameSlot) bool {
	return slot.can_rename && app.annotations.frame_mode && app.annotation_ready()
}

fn (mut app Workbench) handle_frame_event(event string) bool {
	if event.starts_with('annotation-frame-row:') {
		index := event.all_after(':').int()
		if !app.annotations.busy && index >= 0 && index < app.frame_slots.len {
			slot := app.frame_slots[index]
			if slot.key() != app.annotations.frame.key {
				app.select_frame_slot(slot)
				app.annotations.error = ''
				app.annotations.note = ''
			}
		}
		return true
	}
	match event {
		frame_name_id, 'annotation-frame-save' {
			slot := app.selected_frame_slot() or { return true }
			if !app.frame_name_ready(slot) { return true }
			name := ui2.text(frame_name_id)
			changes := annotation_field_args('name', slot.name_override, name.trim_space())
			app.annotations.frame.name = name
			app.annotations.frame.edited = changes.len > 0
			app.annotations.error = ''
			app.annotations.note = ''
			if event == 'annotation-frame-save' && changes.len > 0 {
				mut args := ['annotate', app.path, 'frame', app.annotations.target.address,
					slot.offset]
				args << changes
				app.write_annotations(args, 'Stack slot name saved.')
			}
		}
		else { return false }
	}
	return true
}
