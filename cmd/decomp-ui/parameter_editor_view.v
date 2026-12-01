module main

import math
import ui2

fn (app &Workbench) parameter_controls(frame ui2.Rect, y f64) []ui2.Element {
	width := frame.width - 28
	param := app.selected_parameter() or {
		message := if app.requested != '' {
			'Analyzing parameters…'
		} else if app.code_note != '' {
			app.code_note
		} else {
			'No parameters were recovered for this function.'
		}
		return [code_panel_note('parameter-status', message, ui2.rect(14, y, width, 80), 13)]
	}
	state := &app.annotations
	stacked := width < 570
	list_width := if stacked { width } else { math.min(410, width * 0.42) }
	list_height := if stacked {
		math.min(116, f64(app.displayed_parameters.len) * 48)
	} else {
		math.max(48, frame.height - y - 14)
	}
	mut rows := []ui2.Element{cap: app.displayed_parameters.len}
	for index, row in app.displayed_parameters {
		active := state.parameter.index == index
		title := '${row.position}. ${row.name}'
		rows << ui2.Element{
			...ui2.button_view('annotation-parameter-row:${index}', ui2.rect(0, f64(index) * 48,
				list_width, 48), ui2.BoxStyle{ bg: if active { selected_bg } else { header_bg } }, [
				label(title, 10, 3, list_width - 20, 21, 13, text_fg, active),
				label('${row.typ}  ·  ${row.location}  ·  ${row.status}', 10, 26, list_width - 20,
					17, 11, muted, false),
			])
			accessibility_label: 'Parameter ${row.position}, ${row.name}'
			enabled:             !state.busy
		}
	}
	mut children := [ui2.scroll('parameter-list-${app.generation}-${app.selected}', ui2.rect(14,
		y, list_width, list_height), header_bg, rows)]
	x := if stacked { 14.0 } else { 26 + list_width }
	inspector_y := if stacked { y + list_height + 10 } else { y }
	inspector_width := frame.width - x - 14
	if state.current.sig != '' || param.position < 1 || param.position > 64 {
		message := if state.current.sig != '' {
			'The C signature override in Function defines these parameters.'
		} else {
			'Parameter overrides are available for positions 1 through 64.'
		}
		children << code_panel_note('parameter-status', message, ui2.rect(x, inspector_y + 6,
			inspector_width, 54), 13)
		return children
	}
	ready := app.parameter_ready(param)
	children << label('Parameter name override', x, inspector_y, inspector_width,
		22, 13, text_fg, true)
	children << ui2.Element{
		...ui2.text_field_with_change(parameter_name_id, 'Use recovered name', state.parameter.name,
			ui2.rect(x, inspector_y + 24, inspector_width, 32), ui2.BoxStyle{ bg: header_bg, radius: 5 },
			ui2.TextStyle{ color: text_fg, size: 14 }, ui2.keyboard_default)
		accessibility_label: 'Parameter name override'
		enabled:             ready
		autocorrect:         false
	}
	children << label('Parameter C type override', x, inspector_y + 65, inspector_width,
		22, 13, text_fg, true)
	children << ui2.Element{
		...ui2.text_area(parameter_type_id, state.parameter.typ, ui2.rect(x, inspector_y + 90,
			inspector_width, 40), ui2.BoxStyle{ bg: header_bg, radius: 5 },
			ui2.TextStyle{ color: text_fg, size: 13, font_family: ui2.code_editor_font_family() })
		accessibility_label: 'Parameter C type override'
		enabled:             ready
		autocorrect:         false
	}
	changed := parameter_changes(param, state.parameter.name, state.parameter.typ).len > 0
	children << workspace_button('annotation-parameter-save', 'Save Parameter',
		ui2.rect(x, inspector_y + 142, 129, 32), true, ready && changed)
	if inspector_width >= 375 {
		children << label('Empty fields restore recovered values.', x + 140, inspector_y + 142,
			inspector_width - 140, 32, 12, muted, false)
	}
	message := if state.error == '' { state.note } else { state.error }
	if message != '' {
		children << code_panel_note('parameter-save-result', message, ui2.rect(x, inspector_y + 181,
			inspector_width, math.max(24, frame.height - inspector_y - 189)), 13)
	}
	return children
}
