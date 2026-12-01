module main

import math
import ui2

fn (row DefinedDataRow) kind_label() string {
	return match row.kind {
		'project' { 'Project type' }
		'object' { 'Object' }
		'import' { 'Import slot' }
		'pointer' { 'Relocated pointer' }
		'ifunc-resolver' { 'Resolver slot' }
		else { row.kind }
	}
}

fn (app &Workbench) defined_data_item(index int, frame ui2.Rect) ui2.Element {
	row := app.defined_data.result.rows[index]
	active := app.defined_data.selected == index
	kind := if row.type_name != '' { row.type_name } else { row.kind_label() }
	metadata := '${row.address}  ·  ${kind}  ·  ${row.size} B'
	return ui2.Element{
		...ui2.button_view('defined-data-row:${index}', frame, ui2.BoxStyle{
			bg:            if active { selected_bg } else { panel_bg }
			border_bottom: 1
			border_color:  border
		}, [
			label(row.name, 10, 2, frame.width - 20, 23, 13, text_fg, active),
			memory_mono(metadata, ui2.rect(10, 24, frame.width - 20, 18),
				if active { accent } else { muted }, .left, false),
		])
		enabled:             !app.defined_data.busy
		accessibility_label: '${row.name}, ${metadata}'
	}
}

fn (mut app Workbench) scroll_defined_data() {
	app.defined_data.scroll = ui2.scroll_offset(defined_data_list_id)
	view := &app.defined_data
	layout := ui2.virtual_list_fixed(view.result.rows.len, defined_data_row_height, 0) or { return }
	visible := layout.range(view.viewport, view.scroll, 3)
	if visible.start != view.visible.start || visible.end != view.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) defined_data_list(frame ui2.Rect) ui2.Element {
	layout := ui2.virtual_list_fixed(app.defined_data.result.rows.len, defined_data_row_height, 0) or { panic(err) }
	app.defined_data.viewport = frame.height
	app.defined_data.visible = layout.range(frame.height, app.defined_data.scroll, 3)
	return ui2.virtual_list(
		id:                  defined_data_list_id
		frame:               frame
		layout:              layout
		offset:              app.defined_data.scroll
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: 'Defined data'
		item:                fn [app] (index int, row ui2.Rect) ui2.Element {
			return app.defined_data_item(index, row)
		}
	) or { panic(err) }
}

fn (details &DefinedDataDetails) detail_text() string {
	row := &details.row
	mut lines := ['${row.name}  ·  ${row.address}', '', 'Kind        ${row.kind_label()}',
		'Size        ${row.size} bytes']
	if row.type_name != '' { lines << 'Type        ${row.type_name}' }
	if row.alignment > 0 { lines << 'Alignment   ${row.alignment} bytes' }
	if details.section != '' { lines << 'Section     ${details.section}' }
	if details.file_offset != '' { lines << 'File offset ${details.file_offset}' }
	if details.file_bytes < row.size {
		lines << 'Backing     ${details.file_bytes} file bytes, ${row.size - details.file_bytes} zero-fill'
	}
	if details.import_name != '' { lines << 'Import      ${details.import_name}' }
	if details.import_library != '' { lines << 'Library     ${details.import_library}' }
	if details.target.address != '' {
		lines << '${details.target_kind}     ${details.target.address}  ${details.target.name}'
	}
	if details.comment != '' { lines << ['', details.comment] }
	if details.components.len > 0 {
		lines << ['', 'Components']
		for part in details.components {
			value := if part.value == '' { '' } else { ' = ${part.value}' }
			lines << '+0x${part.offset:x}  ${part.name}  ·  ${part.type_name}  ·  ${part.size} B${value}'
		}
		if details.components_truncated { lines << 'Additional components omitted' }
	}
	lines << ['', if u64(details.preview_length) < row.size {
		'First ${details.preview_length} bytes'
	} else {
		'Bytes'
	}, details.bytes.trim_space()]
	return lines.join('\n')
}

fn (app &Workbench) defined_data_details_panel(frame ui2.Rect) ui2.Element {
	view := &app.defined_data
	row := app.selected_defined_data() or {
		return code_panel('defined-data-empty', 'Data Details', frame, CodeDocument{},
			'Select defined data to inspect it.', false)
	}
	ready := !view.busy
	wide := frame.width >= 452
	mut children := [
		workspace_button('defined-data-memory', 'Open Memory', ui2.rect(9, 8, 100, 28), false, ready),
		workspace_button('defined-data-references', 'Find References', ui2.rect(115, 8, 113, 28),
			false, ready && !app.references.busy),
	]
	can_annotate := app.function_index(row.address) < 0
	has_target := view.details.target.address != ''
	if can_annotate {
		children << workspace_button('defined-data-annotate', 'Annotate Data…',
			ui2.rect(if wide { 234 } else { 9 }, if wide { 8 } else { 42 }, 115, 28),
			false, ready && !app.annotations.busy)
	}
	if has_target {
		children << workspace_button('defined-data-target', 'Open Target',
			ui2.rect(if wide { 355 } else { 130 }, if wide { 8 } else { 42 }, 88, 28),
			false, ready)
	}
	y := if wide || (!can_annotate && !has_target) { 44.0 } else { 78.0 }
	doc := CodeDocument{
		text: if view.details.row.address == row.address {
			view.details.detail_text()
		} else {
			''
		}
	}
	note := if doc.text != '' {
		''
	} else if view.detail_note != '' {
		view.detail_note
	} else {
		'Reading defined data…'
	}
	children << code_panel('defined-data-detail-${app.generation}-${row.address}', 'Data Details',
		ui2.rect(1, y, frame.width - 2, math.max(frame.height - y - 1, 1)), doc, note, false)
	return panel(frame, children)
}

fn (mut app Workbench) defined_data_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 750
	minimum := if wide { 390.0 } else { 605.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('defined-data-scroll', frame, workspace_bg, .vertical_only, [
			app.defined_data_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.defined_data_contents(frame, wide)
}

fn (mut app Workbench) defined_data_contents(frame ui2.Rect, wide bool) ui2.Element {
	view := &app.defined_data
	ready := app.format != '' && !view.busy
	count := view.result.rows.len
	paged := view.result.total > defined_data_page_size
	may_page := ready && view.query == view.applied_query && view.category == view.applied_category
	mut children := [
		label('Defined Data', 12, 4, frame.width - 24, 28, 15, text_fg, true),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(defined_data_query_id, 'defined-data-search',
				'Filter by name, type, or address', view.query, ui2.rect(12, 36, frame.width - 100, 30),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
				ui2.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Filter defined data'
		},
		workspace_button('defined-data-search', 'Search', ui2.rect(frame.width - 80, 36, 68, 30), true, ready),
		workspace_button('defined-data-filter:', 'All', ui2.rect(12, 74, 44, 29),
			view.category == '', ready),
		workspace_button('defined-data-filter:typed', 'Typed', ui2.rect(62, 74, 57, 29),
			view.category == 'typed', ready),
		workspace_button('defined-data-filter:objects', 'Objects', ui2.rect(125, 74, 65, 29),
			view.category == 'objects', ready),
		workspace_button('defined-data-filter:slots', 'Slots', ui2.rect(196, 74, 52, 29),
			view.category == 'slots', ready),
	]
	if paged {
		children << [
			workspace_button('defined-data-prev', 'Previous', ui2.rect(frame.width - 144, 109, 72, 28),
				false, may_page && view.cursor > 0),
			workspace_button('defined-data-next', 'Next', ui2.rect(frame.width - 66, 109, 54, 28),
				false, may_page && view.cursor + count < view.result.total),
		]
	}
	summary := if view.busy {
		'Reading defined data…'
	} else if view.note != '' {
		view.note
	} else if paged {
		'${view.cursor + 1}–${view.cursor + count} of ${view.result.total} definitions'
	} else if count > 0 {
		'${count} ${if count == 1 { 'definition' } else { 'definitions' }}'
	} else if view.loaded {
		'No defined data matches these filters.'
	} else {
		app.status
	}
	children << label(summary, 12, 109, frame.width - if paged { 160 } else { 24 },
		28, 12, muted, false)
	if count > 0 {
		top := 144.0
		available := frame.height - top - 12
		list_width := if wide { (frame.width - 34) * 0.38 } else { frame.width - 24 }
		list_height := if wide { available } else { math.min(210.0, available * 0.43) }
		details_frame := if wide {
			ui2.rect(list_width + 22, top, frame.width - list_width - 34, available)
		} else {
			ui2.rect(12, top + list_height + 8, list_width, available - list_height - 8)
		}
		children << app.defined_data_list(ui2.rect(12, top, list_width, list_height))
		children << app.defined_data_details_panel(details_frame)
	}
	return panel(frame, children)
}
