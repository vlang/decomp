module main

import math
import os
import ui2

fn debug_memory_field(id string, value string, caption string, frame ui2.Rect, enabled bool) ui2.Element {
	return ui2.Element{
		...ui2.text_field_with_change_and_submit(id, 'debug-memory-read', caption, value, frame,
			ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ size: 13, color: text_fg }, ui2.keyboard_default)
		enabled:             enabled
		autocorrect:         false
		accessibility_label: caption
	}
}

fn (app &Workbench) debug_memory_panel(frame ui2.Rect) ui2.Element {
	view := &app.debug_memory
	width := frame.width
	stopped := view.phase == .stopped && !view.reading
	stack := width < 440
	controls_y := if stack { 107.0 } else { 73.0 }
	mut children := [
		label('Debug Memory', 12, 7, width - 147, 28, 15, text_fg, true),
		workspace_button('debug-memory-image', 'Image Memory', ui2.rect(width - 127, 7, 115, 28), false, true),
		ui2.Element{
			...label(os.file_name(app.path), 12, 41, width - 24, 25, 13, text_fg, false)
			tooltip: app.path
		},
		workspace_button('debug-memory-launch', 'Launch', ui2.rect(12, 73, 86, 28), false,
			view.phase == .idle && app.format != '' && os.is_executable(app.path)),
		workspace_button('debug-memory-continue', 'Continue', ui2.rect(104, 73, 84, 28), false, stopped),
		workspace_button('debug-memory-pause', 'Pause', ui2.rect(if stack { 12 } else { 194 }, controls_y, 74, 28),
			false, view.phase == .running && !view.reading),
		workspace_button('debug-memory-end', 'End Debugging', ui2.rect(if stack { 92 } else { 274 }, controls_y, 121, 28),
			false, view.phase !in [.idle, .ending]),
	]
	base_y := controls_y + 33
	base := if address := view.image_base {
		'Image base 0x${address:x}'
	} else {
		'Runtime address or +image offset'
	}
	field_y := base_y + 28
	children << [
		label(base, 12, base_y, width - 24, 24, 12, muted, false),
		debug_memory_field('debug-memory-address', view.address, 'Runtime address or +image offset',
			ui2.rect(12, field_y, width - 195, 29), view.phase != .ending),
		debug_memory_field('debug-memory-length', view.length, 'Byte count',
			ui2.rect(width - 175, field_y, 64, 29), view.phase != .ending),
		workspace_button('debug-memory-read', if view.bytes.len == 0 { 'Read' } else { 'Reread' },
			ui2.rect(width - 100, field_y, 88, 29), false, stopped),
	]
	status := if view.note != '' {
		view.note
	} else {
		'Launch the executable to inspect its process memory.'
	}
	children << ui2.Element{
		...label(status, 12, field_y + 34, width - 24, 25, 12, muted, false)
		tooltip: status
	}
	if view.bytes.len > 0 {
		children << label('Last read · ${view.bytes.len} bytes at 0x${view.start:x}', 12, field_y + 60,
			width - 24, 22, 12, muted, false)
		y := field_y + 86
		capture := MemoryView{ page: MemoryPage{ start: view.start, length: view.bytes.len }, bytes: view.bytes }
		children << capture.memory_dump(ui2.rect(11, y, width - 22, math.max(frame.height - y - 11, 1)),
			view.changes, true)
	}
	return panel(frame, children)
}
