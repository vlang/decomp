module main

import math
import ui2

const transfer_list_id = 'transfer-items'
const transfer_row_height = 62.0

struct TransferFilter {
	key   string
	title string
	width f64
}

const transfer_filters = [
	TransferFilter{ key: '', title: 'All', width: 44 },
	TransferFilter{ key: 'ready', title: 'Ready', width: 71 },
	TransferFilter{ key: 'conflict', title: 'Conflicts', width: 87 },
	TransferFilter{ key: 'skipped', title: 'Skipped', width: 86 },
	TransferFilter{ key: 'unchanged', title: 'Unchanged', width: 106 },
]

fn (row TransferRow) property_title() string {
	kind := match row.from.all_before(':') {
		'func' { 'Function' }
		'line' { 'Instruction' }
		'global' { 'Data' }
		'param' { 'Parameter' }
		'frame' { 'Stack slot' }
		'field' { 'Field' }
		'types.h' { 'Type' }
		else { 'Annotation' }
	}
	property := if row.property == 'sig' { 'signature' } else { row.property }
	return '${kind} ${property}'
}

fn (row TransferRow) status_title(applied bool) string {
	return if row.status == 'ready' && applied { 'Applied' } else { row.status.capitalize() }
}

fn (row TransferRow) detail_text(applied bool) string {
	mut lines := [
		'${row.status_title(applied)} · ${row.property_title()}',
		'',
		'Source       ${row.from}',
		'Destination  ${if row.to == '' { '—' } else { row.to }}',
	]
	if row.evidence != '' { lines << 'Match        ${row.evidence.replace('_', ' ')}' }
	if row.code != '' { lines << 'Code         ${row.code.replace('_', ' ')}' }
	if row.reason != '' {
		lines << ['', row.reason]
	}
	lines << ['', 'Source value', row.value]
	if row.existing != '' {
		lines << ['', 'Existing destination value', row.existing]
	}
	return lines.join('\n')
}

fn (app &Workbench) transfer_item(position int, frame ui2.Rect) ui2.Element {
	view := &app.transfer
	index := view.matches[position]
	row := view.report.rows[index]
	active := view.selected == index
	title := '${row.status_title(view.report.written > 0)} · ${row.property_title()}'
	locations := '${row.from}  →  ${if row.to == '' { '—' } else { row.to }}'
	preview := if row.reason == '' { row.value.all_before('\n') } else { row.reason }
	status_color := match row.status {
		'conflict' { flow_not_taken_color }
		'ready' { flow_taken_color }
		else { muted }
	}
	return ui2.Element{
		...ui2.button_view('transfer-row:${index}', frame, ui2.BoxStyle{
			bg:            if active { selected_bg } else { panel_bg }
			border_bottom: 1
			border_color:  border
		}, [
			label(title, 9, 3, frame.width - 18, 19, 12, status_color, true),
			label(locations, 9, 22, frame.width - 18, 19, 12, text_fg, active),
			label(preview, 9, 41, frame.width - 18, 17, 11, muted, false),
		])
		accessibility_label: '${title}, ${locations}'
		tooltip:             locations
	}
}

fn (mut app Workbench) scroll_transfer_rows() {
	app.transfer.scroll = ui2.scroll_offset(transfer_list_id)
	layout := ui2.virtual_list_fixed(app.transfer.matches.len, transfer_row_height, 0) or { return }
	visible := layout.range(app.transfer.viewport, app.transfer.scroll, 3)
	if visible.start != app.transfer.visible.start || visible.end != app.transfer.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) transfer_list(frame ui2.Rect) ui2.Element {
	if app.transfer.matches.len == 0 {
		return panel(frame, [
			label('No items in this view.', 12, 8, frame.width - 24, 26, 13, muted, false),
		])
	}
	layout := ui2.virtual_list_fixed(app.transfer.matches.len, transfer_row_height, 0) or { panic(err) }
	app.transfer.viewport = math.max(frame.height - 2, 1)
	app.transfer.visible = layout.range(app.transfer.viewport, app.transfer.scroll, 3)
	return panel(frame, [
		ui2.virtual_list(
			id:                  transfer_list_id
			frame:               ui2.rect(1, 1, frame.width - 2, app.transfer.viewport)
			layout:              layout
			offset:              app.transfer.scroll
			theme:               ui2.ComponentTheme{ background: panel_bg }
			accessibility_label: 'Transfer items'
			item:                fn [app] (index int, row ui2.Rect) ui2.Element {
				return app.transfer_item(index, row)
			}
		) or { panic(err) },
	])
}

fn (app &Workbench) transfer_status() string {
	return match app.transfer.job {
		.creating { 'Creating destination project…' }
		.previewing { 'Preparing annotation transfer…' }
		.applying { 'Applying the reviewed transfer…' }
		.idle {
			if app.transfer.note != '' { return app.transfer.note }
			if app.format == '' { return 'Open the source executable.' }
			if !has_workbench_project(app.path) { return 'Create a project for the source first.' }
			if app.program_diff.target == '' { return 'Choose or drop the destination executable.' }
			if app.path == app.program_diff.target {
				return 'Choose a different destination executable.'
			}
			if !has_workbench_project(app.program_diff.target) {
				return 'Create a project for the destination.'
			}
			'Preview the transfer to review its items.'
		}
	}
}

fn (mut app Workbench) transfer_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 760
	minimum := if wide { 420.0 } else { 630.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('transfer-panel-scroll', frame, workspace_bg, .vertical_only, [
			app.transfer_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.transfer_contents(frame, wide)
}

fn (mut app Workbench) transfer_contents(frame ui2.Rect, wide bool) ui2.Element {
	can_choose := app.path != '' && app.transfer.job == .idle && !app.program_diff.busy
	has_target := has_workbench_project(app.program_diff.target)
	ready := app.transfer_available()
	note := app.transfer_status()
	mut children := [
		label('Source', 12, 9, 91, 30, 13, muted, true),
		ui2.Element{
			...label(present_path(app.path), 107, 9, frame.width - 119, 30, 13, text_fg, false)
			tooltip: app.path
		},
		label('Destination', 12, 42, 91, 30, 13, muted, true),
		ui2.Element{
			...label(present_path(app.program_diff.target), 107, 42, frame.width - 238, 30, 13, text_fg, false)
			tooltip: app.program_diff.target
		},
		workspace_button('diff-target', 'Choose File…', ui2.rect(frame.width - 127, 42, 115, 30),
			false, can_choose),
		workspace_button(if has_target { 'transfer-preview' } else { 'transfer-create' },
			if has_target { 'Preview Transfer' } else { 'Create Project' },
			ui2.rect(12, 81, 132, 32), true, ready),
		workspace_button('transfer-apply', 'Apply Transfer', ui2.rect(151, 81, 121, 32),
			false, app.transfer_can_apply()),
		ui2.Element{
			...code_panel_note('transfer-status', note, ui2.rect(12, 123, frame.width - 24, 34), 13)
			tooltip: note
		},
	]
	if app.transfer.report.rows.len == 0 { return panel(frame, children) }
	mut x := 12.0
	mut y := 158.0
	for filter in transfer_filters {
		if x + filter.width > frame.width - 12 {
			x = 12
			y += 34
		}
		title := if filter.key == 'ready' && app.transfer.report.written > 0 {
			'Applied'
		} else {
			filter.title
		}
		children << workspace_button('transfer-filter:${filter.key}', title,
			ui2.rect(x, y, filter.width, 28), filter.key == app.transfer.filter, true)
		x += filter.width + 6
	}
	y += 37
	body_height := frame.height - y - 12
	list_width := if wide { (frame.width - 33) * 0.48 } else { frame.width - 24 }
	list_height := if wide { body_height } else { body_height * 0.49 }
	detail_frame := if wide {
		ui2.rect(21 + list_width, y, frame.width - list_width - 33, body_height)
	} else {
		ui2.rect(12, y + list_height + 9, frame.width - 24, body_height - list_height - 9)
	}
	children << app.transfer_list(ui2.rect(12, y, list_width, list_height))
	selected := app.transfer.selected
	detail := if selected >= 0 && selected < app.transfer.report.rows.len {
		app.transfer.report.rows[selected].detail_text(app.transfer.report.written > 0)
	} else {
		''
	}
	children << code_panel('transfer-detail-${app.generation}-${selected}', 'Details',
		detail_frame, CodeDocument{ text: detail },
		if detail == '' { 'Select an item to review its values.' } else { '' }, false)
	return panel(frame, children)
}
