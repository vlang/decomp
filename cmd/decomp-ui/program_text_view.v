module main

import math
import ui2

const program_text_row_height = 39.0

fn (hit ProgramTextHit) kind_label() string {
	return match hit.kind {
		'label' { 'Label' }
		'function-comment' { 'Function comment' }
		'instruction-comment' { 'Instruction comment' }
		'data-comment' { 'Data comment' }
		else { 'Instruction' }
	}
}

fn (view &ProgramTextView) match_list(frame ui2.Rect) ui2.Element {
	mut rows := []ui2.Element{cap: view.result.matches.len}
	for index, hit in view.result.matches {
		kind := hit.kind_label()
		rows << ui2.Element{
			...ui2.button_view('program-text-hit:${index}', ui2.rect(0,
				f64(index) * program_text_row_height, frame.width, program_text_row_height),
				ui2.BoxStyle{ bg: if index % 2 == 0 { workspace_bg } else { panel_bg } }, [
					label('${hit.address}  ·  ${kind}', 9, 1, frame.width - 18, 19, 11, accent, true),
					label(hit.text, 9, 18, frame.width - 18, 20, 13, text_fg, false),
				])
			enabled:             !view.busy
			accessibility_label: '${hit.address}, ${kind}, ${hit.text}'
			tooltip:             hit.text
		}
	}
	return ui2.scroll_persistent(program_text_list_id, frame, workspace_bg, rows)
}

fn (app &Workbench) program_text_panel(frame ui2.Rect) ui2.Element {
	minimum := if frame.width < 320 { 298.0 } else { 265.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('program-text-panel-scroll', frame, workspace_bg, .vertical_only, [
			app.program_text_contents(ui2.rect(0, 0, frame.width, minimum)),
		])
	}
	return app.program_text_contents(frame)
}

fn (app &Workbench) program_text_contents(frame ui2.Rect) ui2.Element {
	view := &app.program_text
	ready := app.format != '' && !view.busy
	can_submit := ready && view.query.trim_space() != '' && (!view.function_only || app.selected >= 0)
	narrow := frame.width < 320
	options_y := if narrow { 145.0 } else { 112.0 }
	status_y := options_y + 34
	paged := view.result.total > program_text_page_size
	count := view.result.matches.len
	note := if view.busy {
		'Searching program text…'
	} else if view.note != '' {
		view.note
	} else if app.format == '' {
		app.status
	} else if count > 0 {
		scope := if view.function_address != '' { ' · ${view.function_address}' } else { '' }
		'${view.cursor + 1}–${view.cursor + count} of ${view.result.total}${scope}'
	} else {
		'Search decoded instructions, mapped labels, or saved comments.'
	}
	mut children := [
		label('Search Text', 12, 6, frame.width - 116, 27, 15, text_fg, true),
		workspace_button('workspace-scalars', 'Scalars…', ui2.rect(frame.width - 94, 6, 82, 27),
			false, ready),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(program_text_input_id, 'program-text-run',
				'Text to find', view.query, ui2.rect(12, 41, frame.width - 97, 32),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
				ui2.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Program text query'
		},
		workspace_button('program-text-run', 'Search', ui2.rect(frame.width - 78, 41, 66, 32),
			true, can_submit),
		workspace_button('program-text-category:', 'All', ui2.rect(12, 80, 39, 27),
			view.category == '', ready),
		workspace_button('program-text-category:labels', 'Labels', ui2.rect(56, 80, 55, 27),
			view.category == 'labels', ready),
		workspace_button('program-text-category:instructions', 'Instructions', ui2.rect(116, 80, 98, 27),
			view.category == 'instructions', ready),
		workspace_button('program-text-category:comments', 'Comments',
			ui2.rect(if narrow { 12 } else { 219 }, if narrow { 113 } else { 80 }, 87, 27),
			view.category == 'comments', ready),
		diff_option('program-text-match-case', 'Match case', view.match_case,
			ui2.rect(12, options_y, 108, 25), ready),
		diff_option('program-text-function-only', 'Current function', view.function_only,
			ui2.rect(125, options_y, 145, 25), ready && (app.selected >= 0 || view.function_only)),
	]
	if paged {
		children << workspace_button('program-text-prev', 'Previous', ui2.rect(frame.width - 132, status_y, 66, 26),
			false, ready && view.cursor > 0)
		children << workspace_button('program-text-next', 'Next', ui2.rect(frame.width - 60, status_y, 48, 26),
			false, ready && view.cursor + count < view.result.total)
	}
	if count > 0 {
		list_y := status_y + 32
		children << view.match_list(ui2.rect(12, list_y, frame.width - 24, math.max(frame.height - list_y - 12, 1)))
	}
	children << label(note, 12, status_y, frame.width - if paged { 152 } else { 24 }, 26, 12, muted, false)
	return panel(frame, children)
}
