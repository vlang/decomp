module main

import math
import ui2

fn checksum_bound_field(id string, hint string, value string, frame ui2.Rect, enabled bool) ui2.Element {
	return ui2.Element{
		...ui2.text_field_with_change_and_submit(id, 'checksum-run', hint, value, frame,
			ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
			ui2.keyboard_default)
		accessibility_label: hint
		autocorrect:         false
		enabled:             enabled
	}
}

fn (app &Workbench) checksums_panel(frame ui2.Rect) ui2.Element {
	compact := frame.width < 610
	minimum := if compact { 670.0 } else { 570.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('checksums-scroll', frame, workspace_bg, .vertical_only, [
			app.checksums_contents(ui2.rect(0, 0, frame.width, minimum), compact),
		])
	}
	return app.checksums_contents(frame, compact)
}

fn (app &Workbench) checksums_contents(frame ui2.Rect, compact bool) ui2.Element {
	view := &app.checksums
	ready := app.format != '' && !view.busy
	has_results := view.report.values.len > 0
	width := (frame.width - 32) / 2
	end_x := 20 + width
	complement_x := if compact { 12.0 } else { 255.0 }
	complement_y := if compact { 198.0 } else { 136.0 }
	format_x := if compact { 12.0 } else { 510.0 }
	format_y := if compact { 260.0 } else { 136.0 }
	// Each control group needs its own row once it no longer fits horizontally.
	stack_format := compact || frame.width < 738
	controls_y := if compact {
		format_y
	} else if stack_format {
		198.0
	} else {
		format_y
	}
	controls_x := if stack_format { 12.0 } else { format_x }
	result_y := controls_y + 62
	mut children := [
		label('Checksums', 12, 5, frame.width - 24, 28, 15, text_fg, true),
		label('Start address', 12, 39, width, 22, 13, muted, false),
		label('End address (exclusive)', end_x, 39, width, 22, 13, muted, false),
		checksum_bound_field(checksum_start_id, 'Start address', view.start,
			ui2.rect(12, 64, width, 29), ready),
		checksum_bound_field(checksum_end_id, 'End address (exclusive)', view.end,
			ui2.rect(end_x, 64, width, 29), ready),
		workspace_button('checksum-use-range', 'Use Range', ui2.rect(12, 99, 78, 28),
			false, ready && app.checksum_has_mapped_range()),
		workspace_button('checksum-whole', 'Whole Image', ui2.rect(96, 99, 96, 28),
			view.start == '' && view.end == '', ready),
		workspace_button('checksum-run', 'Generate', ui2.rect(frame.width - 88, 99, 76, 28),
			true, ready),
		label('Arithmetic', 12, 136, 200, 21, 12, muted, false),
		workspace_button('checksum-mode:sum', 'Sum', ui2.rect(12, 158, 48, 27),
			view.mode == 'sum', ready),
		workspace_button('checksum-mode:carry', 'End-around Carry', ui2.rect(66, 158, 120, 27),
			view.mode == 'carry', ready),
		workspace_button('checksum-mode:xor', 'XOR', ui2.rect(192, 158, 46, 27),
			view.mode == 'xor', ready),
		label('Complement', complement_x, complement_y, 200, 21, 12, muted, false),
		workspace_button('checksum-complement:', 'None', ui2.rect(complement_x, complement_y + 22,
			51, 27), view.complement == '', ready),
		workspace_button('checksum-complement:ones', 'One’s', ui2.rect(complement_x + 57,
			complement_y + 22, 58, 27), view.complement == 'ones', ready),
		workspace_button('checksum-complement:twos', 'Two’s', ui2.rect(complement_x + 121,
			complement_y + 22, 58, 27), view.complement == 'twos', ready),
		label('Display', controls_x, controls_y, 200, 21, 12, muted, false),
		workspace_button('checksum-format:hex', 'Hex', ui2.rect(controls_x, controls_y + 22,
			46, 27), view.format == 'hex', ready),
		workspace_button('checksum-format:decimal', 'Decimal', ui2.rect(controls_x + 52,
			controls_y + 22, 66, 27), view.format == 'decimal', ready),
		workspace_button('checksum-format:bytes', 'Byte Order', ui2.rect(controls_x + 124,
			controls_y + 22, 84, 27), view.format == 'bytes', ready),
	]
	info := if view.busy {
		'Calculating checksums…'
	} else if view.note != '' {
		view.note
	} else if has_results {
		'${view.report.bytes} file-backed bytes  ·  ${view.report.spans} ${if view.report.spans == 1 {
			'span'
		} else {
			'spans'
		}}'
	} else {
		'Checksums use file-backed bytes in image address order.'
	}
	children << label(info, 12, result_y, frame.width - 24, 24, 12, muted, false)
	mut output_y := result_y + 32
	if has_results {
		action_y := result_y + 27
		children << [
			workspace_button('checksum-copy', 'Copy Results', ui2.rect(12, action_y, 94, 28),
				false, ready),
			workspace_button('checksum-open', 'Open Bytes', ui2.rect(112, action_y, 90, 28),
				false, ready),
		]
		output_y = action_y + 36
	}
	children << code_panel('checksums-${app.generation}-${view.format}', 'Results',
		ui2.rect(11, output_y, frame.width - 22, math.max(frame.height - output_y - 10, 64)),
		CodeDocument{ text: view.checksum_text() }, '', false)
	return panel(frame, children)
}
