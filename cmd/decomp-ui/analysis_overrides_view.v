module main

import math
import ui2

fn (app &Workbench) analysis_overrides_panel(frame ui2.Rect) ui2.Element {
	minimum := if frame.width < 680 { 825.0 } else { 590.0 }
	if frame.height < minimum {
		content := app.analysis_overrides_contents(ui2.rect(0, 0, frame.width, minimum))
		return ui2.scroll('analysis-overrides-scroll', frame, panel_bg, [content])
	}
	return app.analysis_overrides_contents(frame)
}

fn analysis_override_input(id string, placeholder string, value string, frame ui2.Rect, enabled bool) ui2.Element {
	return ui2.Element{
		...ui2.text_field_with_change(id, placeholder, value, frame,
			ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 }, ui2.keyboard_default)
		accessibility_label: placeholder
		enabled:             enabled
		autocorrect:         false
	}
}

fn (app &Workbench) analysis_overrides_contents(frame ui2.Rect) ui2.Element {
	width := math.max(0, frame.width - 28)
	state := &app.analysis_overrides
	available := app.analysis_overrides_available()
	editable := available && state.loaded && state.current.has_project
	mut children := [
		label('Analysis Overrides', 14, 9, width, 28, 16, text_fg, true),
		workspace_button('workspace-annotations', 'Annotations', ui2.rect(14, 43, 105, 30), false, state.active == ''),
		workspace_button('analysis-overrides-refresh', 'Refresh', ui2.rect(127, 43, 82, 30), false, available),
	]
	if app.path == '' {
		children << label('Open a binary to edit analysis overrides.', 14, 87, width, 28, 14, muted, false)
		return panel(frame, children)
	}
	help := 'These records change discovery and analysis. Use one JSON object or an array.\nkind selects function, code, data, noreturn, jump, call, signature or call_signature.\naddress is a quoted image address; end is exclusive. Include by and note for provenance.'
	children << code_panel_note('analysis-overrides-help', help, ui2.rect(14, 84, width, 79), 12)
	message := if state.error != '' { state.error } else { state.note }
	if !state.current.has_project {
		if state.loaded && state.error == '' {
			children << label('Create a project to save analysis overrides.', 14, 176, width, 28, 13, muted, false)
			children << workspace_button('analysis-overrides-init', 'Create Project', ui2.rect(14, 211, 125, 32), true, available)
		}
		children << code_panel_note('analysis-overrides-message', if message != '' {
			message
		} else if !state.loaded {
			'Loading saved overrides…'
		} else {
			''
		}, ui2.rect(14, 252, width, 100), 13)
		return panel(frame, children)
	}
	wide := frame.width >= 680
	field_width := if wide { math.min(255, (width - 140) / 2) } else { (width - 8) / 2 }
	children << label('Image address', 14, 171, field_width, 21, 12, text_fg, true)
	children << analysis_override_input(analysis_overrides_address_id, 'Image address, e.g. 0x401000',
		state.address, ui2.rect(14, 195, field_width, 31), editable)
	children << label('Optional exclusive end', 22 + field_width, 171, field_width, 21, 12, text_fg, true)
	children << analysis_override_input(analysis_overrides_end_id, 'Exclusive range end', state.end,
		ui2.rect(22 + field_width, 195, field_width, 31), editable)
	current_x := if wide { 30 + field_width * 2 } else { 14.0 }
	current_y := if wide { 195.0 } else { 234.0 }
	children << workspace_button('analysis-overrides-current', 'Current Function', ui2.rect(current_x, current_y, 124, 31),
		false, editable && app.selected_function_address() != '')
	mut x := 14.0
	mut y := if wide { 237.0 } else { 276.0 }
	for button in [
		AnnotationButton{ id: 'analysis-overrides-example:function', title: 'Add Function', width: 105 },
		AnnotationButton{ id: 'analysis-overrides-example:noreturn', title: 'Add No Return', width: 112 },
		AnnotationButton{ id: 'analysis-overrides-example:signature', title: 'Signature Example', width: 142 },
	] {
		if x > 14 && x + button.width + 14 > frame.width {
			x = 14
			y += 36
		}
		children << workspace_button(button.id, button.title, ui2.rect(x, y, button.width, 30),
			false, editable && state.address.trim_space() != '')
		x += button.width + 7
	}
	y += 40
	children << label('Batch to append', 14, y, width, 23, 13, text_fg, true)
	y += 28
	reserve := if wide {
		if message == '' { 44.0 } else { 110.0 }
	} else {
		if message == '' { 88.0 } else { 154.0 }
	}
	body_height := math.max(120, frame.height - y - reserve)
	editor_width := if wide { (width - 12) * 0.5 } else { width }
	editor_height := if wide { body_height - 42 } else { (body_height - 101) * 0.5 }
	children << ui2.Element{
		...ui2.text_area(analysis_overrides_draft_id, state.draft, ui2.rect(14, y, editor_width, math.max(80, editor_height)),
			ui2.BoxStyle{ bg: header_bg, radius: 5 },
			ui2.TextStyle{ color: text_fg, size: 13, font_family: ui2.code_editor_font_family() })
		accessibility_label: 'Analysis override JSON batch'
		enabled:             editable
		autocorrect:         false
	}
	actions_y := y + math.max(80, editor_height) + 8
	has_draft := state.draft.trim_space() != ''
	children << workspace_button('analysis-overrides-validate', 'Validate', ui2.rect(14, actions_y, 85, 31), false, editable && has_draft)
	children << workspace_button('analysis-overrides-apply', 'Apply', ui2.rect(107, actions_y, 80, 31), true, editable && has_draft)
	report_x := if wide { 26 + editor_width } else { 14.0 }
	report_y := if wide { y } else { actions_y + 42 }
	report_width := if wide { width - editor_width - 12 } else { width }
	report_height := if wide {
		body_height
	} else {
		math.max(120, frame.height - report_y - reserve)
	}
	title := if state.show_log {
		'Saved audit log'
	} else if state.has_preview {
		'Proposed effective overrides'
	} else {
		'Saved effective overrides'
	}
	report := if state.show_log {
		if state.current.text == '' { 'No saved records.' } else { state.current.text }
	} else if state.has_preview {
		analysis_overrides_summary(&state.preview)
	} else {
		analysis_overrides_summary(&state.current)
	}
	children << code_panel('analysis-overrides-records', title, ui2.rect(report_x, report_y, report_width, report_height),
		CodeDocument{ text: report }, '', false)
	footer_y := frame.height - reserve + 6
	children << workspace_button('analysis-overrides-effective', 'Effective', ui2.rect(14, footer_y, 83, 28), !state.show_log, true)
	children << workspace_button('analysis-overrides-log', 'Audit Log', ui2.rect(105, footer_y, 85, 28), state.show_log, true)
	children << code_panel_note('analysis-overrides-retract', 'Retract a saved record by appending {"kind":"noreturn","address":"0x401000","delete":true}.',
		ui2.rect(if wide { 204.0 } else { 14.0 }, if wide { footer_y } else { footer_y + 34 },
			if wide { width - 190 } else { width }, 34), 11)
	if message != '' {
		children << code_panel_note('analysis-overrides-message', message,
			ui2.rect(14, frame.height - 56, width, 48), 12)
	}
	return panel(frame, children)
}
