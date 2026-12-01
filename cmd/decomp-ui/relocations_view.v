module main

import math
import ui2

fn (row RelocationRow) status_label() string {
	return match row.status {
		'resolved' { 'Resolved' }
		'resolver' { 'Resolver' }
		'binding' { 'Import binding' }
		'unresolved' { 'Unresolved' }
		'unsupported' { 'Unsupported' }
		'skipped' { 'Skipped' }
		else { row.status }
	}
}

fn (app &Workbench) relocation_item(index int, frame ui2.Rect) ui2.Element {
	row := app.relocations.result.rows[index]
	active := index == app.relocations.selected
	heading := '${row.address}  ·  ${row.type_name}'
	binding := if row.symbol != '' { row.symbol } else { row.target }
	subtitle := if binding != '' {
		'${row.status_label()}  ·  ${binding}'
	} else {
		row.status_label()
	}
	return ui2.Element{
		...ui2.button_view('relocations-row:${index}', frame, ui2.BoxStyle{
			bg:            if active { selected_bg } else { panel_bg }
			border_bottom: 1
			border_color:  border
		}, [
			memory_mono(heading, ui2.rect(10, 3, frame.width - 20, 21),
				if active { accent } else { text_fg }, .left, active),
			label(subtitle, 10, 25, frame.width - 20, 18, 12, muted, false),
		])
		enabled:             !app.relocations.busy
		accessibility_label: '${heading}, ${subtitle}'
	}
}

fn (mut app Workbench) scroll_relocations() {
	app.relocations.scroll = ui2.scroll_offset(relocations_list_id)
	view := &app.relocations
	layout := ui2.virtual_list_fixed(view.result.rows.len, relocation_row_height, 0) or { return }
	visible := layout.range(view.viewport, view.scroll, 3)
	if visible.start != view.visible.start || visible.end != view.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) relocation_list(frame ui2.Rect) ui2.Element {
	layout := ui2.virtual_list_fixed(app.relocations.result.rows.len, relocation_row_height, 0) or { panic(err) }
	app.relocations.viewport = frame.height
	app.relocations.visible = layout.range(frame.height, app.relocations.scroll, 3)
	return ui2.virtual_list(
		id:                  relocations_list_id
		frame:               frame
		layout:              layout
		offset:              app.relocations.scroll
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: 'Matching relocations'
		item:                fn [app] (index int, row ui2.Rect) ui2.Element {
			return app.relocation_item(index, row)
		}
	) or { panic(err) }
}

fn (row RelocationRow) detail_text() string {
	mapped := if row.mapped { '' } else { ' (unmapped)' }
	mut lines := [
		'Address       ${row.address}${mapped}',
		'Source        ${row.source}',
		'Type          ${row.type_name}',
		'Status        ${row.status_label()}',
	]
	if number := row.type_id { lines << 'Type number   ${number}' }
	if row.width > 0 { lines << 'Width         ${row.width} bytes' }
	if value := row.addend { lines << 'Addend        ${value}' }
	if row.symbol != '' { lines << 'Symbol        ${row.symbol}' }
	if row.library != '' { lines << 'Library       ${row.library}' }
	if row.target != '' {
		target_label := if row.status == 'resolver' { 'Resolver      ' } else { 'Target        ' }
		name := if row.target_location.name != '' { '  ${row.target_location.name}' } else { '' }
		lines << '${target_label}${row.target}${name}'
	}
	if row.file_offset != '' { lines << 'File offset   ${row.file_offset}' }
	if row.original_bytes != '' {
		mut pairs := []string{cap: row.original_bytes.len / 2}
		for i := 0; i + 1 < row.original_bytes.len; i += 2 {
			pairs << row.original_bytes[i..i + 2]
		}
		extra := if u64(pairs.len) < row.width { ' (prefix)' } else { '' }
		lines << ['', 'Original file bytes${extra}', pairs.join(' ')]
	} else if row.width > 0 && row.file_offset == '' {
		lines << ['', 'No file-backed bytes at this address.']
	}
	return lines.join('\n')
}

fn (app &Workbench) relocation_details_panel(frame ui2.Rect) ui2.Element {
	row := app.selected_relocation() or { return panel(frame, []) }
	ready := !app.relocations.busy
	show_target := row.target_location.address != ''
	wide := frame.width >= 344
	mut children := [
		workspace_button('relocations-memory', 'Open Memory', ui2.rect(9, 8, 103, 28),
			false, ready && row.mapped),
		workspace_button('relocations-references', 'Find References', ui2.rect(118, 8, 112, 28),
			false, ready && row.mapped && !app.references.busy),
	]
	if show_target {
		children << workspace_button('relocations-target', if row.status == 'resolver' {
			'Open Resolver'
		} else {
			'Open Target'
		}, ui2.rect(if wide { 236 } else { 9 }, if wide { 8 } else { 42 }, 100, 28),
			false, ready)
	}
	y := if show_target && !wide { 78.0 } else { 44.0 }
	children << code_panel('relocation-detail-${app.generation}-${row.index}', 'Relocation Details',
		ui2.rect(1, y, frame.width - 2, math.max(frame.height - y - 1, 1)),
		CodeDocument{ text: row.detail_text() }, '', false)
	return panel(frame, children)
}

fn (mut app Workbench) relocations_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 760
	minimum := if wide { 370.0 } else { 585.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('relocations-scroll', frame, workspace_bg, .vertical_only, [
			app.relocations_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.relocations_contents(frame, wide)
}

fn (mut app Workbench) relocations_contents(frame ui2.Rect, wide bool) ui2.Element {
	view := &app.relocations
	ready := app.format != '' && !view.busy
	count := view.result.rows.len
	paged := view.result.total > relocation_page_size
	may_page := ready && view.query == view.applied_query && view.category == view.applied_category
	mut children := [
		label('Relocations', 12, 4, frame.width - 24, 28, 15, text_fg, true),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(relocations_query_id, 'relocations-search',
				'Filter by address, type, or symbol', view.query, ui2.rect(12, 36, frame.width - 100, 30),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
				ui2.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Filter relocations'
		},
		workspace_button('relocations-search', 'Search', ui2.rect(frame.width - 80, 36, 68, 30),
			true, ready),
		workspace_button('relocations-filter:', 'All', ui2.rect(12, 74, 42, 29),
			view.category == '', ready),
		workspace_button('relocations-filter:resolved', 'Resolved', ui2.rect(60, 74, 74, 29),
			view.category == 'resolved', ready),
		workspace_button('relocations-filter:binding', 'Bindings', ui2.rect(140, 74, 72, 29),
			view.category == 'binding', ready),
		workspace_button('relocations-filter:other', 'Other', ui2.rect(218, 74, 52, 29),
			view.category == 'other', ready),
	]
	if paged {
		children << [
			workspace_button('relocations-prev', 'Previous', ui2.rect(frame.width - 144, 109, 72, 28),
				false, may_page && view.cursor > 0),
			workspace_button('relocations-next', 'Next', ui2.rect(frame.width - 66, 109, 54, 28),
				false, may_page && view.cursor + count < view.result.total),
		]
	}
	summary := if view.busy {
		'Reading relocations…'
	} else if view.note != '' {
		view.note
	} else if paged {
		'${view.cursor + 1}–${view.cursor + count} of ${view.result.total} relocations'
	} else if count > 0 {
		'${count} ${if count == 1 { 'relocation' } else { 'relocations' }}'
	} else if view.loaded {
		if view.applied_query == '' && view.applied_category == '' {
			'No load-time relocations recorded.'
		} else {
			'No relocations match these filters.'
		}
	} else {
		app.status
	}
	children << label(summary, 12, 109, frame.width - if paged { 160 } else { 24 },
		28, 12, muted, false)
	if count > 0 {
		top := 144.0
		available := frame.height - top - 12
		list_width := if wide { (frame.width - 34) * 0.50 } else { frame.width - 24 }
		list_height := if wide { available } else { math.min(210.0, available * 0.44) }
		details := if wide {
			ui2.rect(list_width + 22, top, frame.width - list_width - 34, available)
		} else {
			ui2.rect(12, top + list_height + 8, list_width, available - list_height - 8)
		}
		children << app.relocation_list(ui2.rect(12, top, list_width, list_height))
		children << app.relocation_details_panel(details)
	}
	return panel(frame, children)
}
