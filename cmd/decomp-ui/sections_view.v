module main

import math
import ui2

fn (row SectionRow) title() string {
	return if row.segment != '' { '${row.segment},${row.name}' } else { row.name }
}

fn (row SectionRow) kind_label() string {
	return match row.kind {
		'code' { 'Code' }
		'readonly' { 'Read-only data' }
		'data' { 'Data' }
		'bss' { 'Zero-fill' }
		else { 'Other' }
	}
}

fn (app &Workbench) section_item(index int, frame ui2.Rect) ui2.Element {
	row := app.sections.result.rows[index]
	active := app.sections.selected == index
	title := row.title()
	location := if row.mapped > 0 {
		'${row.start}  ·  ${row.mapped_permissions}'
	} else {
		'Unmapped'
	}
	summary := '${location}  ·  ${row.size} B'
	return ui2.Element{
		...ui2.button_view('section-row:${index}', frame, ui2.BoxStyle{
			bg:            if active { selected_bg } else { panel_bg }
			border_bottom: 1
			border_color:  border
		}, [
			label(title, 10, 3, frame.width - 20, 21, 13, text_fg, active),
			memory_mono(summary, ui2.rect(10, 24, frame.width - 20, 19),
				if active { accent } else { muted }, .left, false),
		])
		enabled:             !app.sections.busy
		accessibility_label: '${title}, ${summary}'
	}
}

fn (mut app Workbench) scroll_sections() {
	app.sections.scroll = ui2.scroll_offset(section_list_id)
	view := &app.sections
	layout := ui2.virtual_list_fixed(view.result.rows.len, section_row_height, 0) or { return }
	visible := layout.range(view.viewport, view.scroll, 3)
	if visible.start != view.visible.start || visible.end != view.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) section_list(frame ui2.Rect) ui2.Element {
	layout := ui2.virtual_list_fixed(app.sections.result.rows.len, section_row_height, 0) or { panic(err) }
	app.sections.viewport = frame.height
	app.sections.visible = layout.range(frame.height, app.sections.scroll, 3)
	return ui2.virtual_list(
		id:                  section_list_id
		frame:               frame
		layout:              layout
		offset:              app.sections.scroll
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: 'Matching memory sections'
		item:                fn [app] (index int, row ui2.Rect) ui2.Element {
			return app.section_item(index, row)
		}
	) or { panic(err) }
}

fn (details &SectionDetails) detail_text() string {
	row := &details.row
	mut lines := [row.title(), '', 'Kind              ${row.kind_label()}',
		'Size              ${row.size} bytes', 'Header flags      ${row.flags}']
	if row.start != '' {
		lines << ['Start             ${row.start}', 'End (exclusive)   ${row.end}',
			'Section flags     ${row.permissions}']
	}
	if row.file_offset != '' {
		lines << ['File offset       ${row.file_offset}', 'Section file size ${row.file_size} bytes']
		if row.available_bytes < row.file_size {
			lines << 'Available         ${row.available_bytes} file bytes'
		}
	}
	if row.mapped > 0 {
		lines << ['Mapped            ${row.mapped} bytes',
			'Mapped permissions ${row.mapped_permissions}',
			'Backing           ${row.mapped - row.zero_fill} file bytes, ${row.zero_fill} zero-fill']
		if row.relro > 0 { lines << 'RELRO             ${row.relro} bytes' }
		if row.mapped < row.size {
			lines << 'Unmapped          ${row.size - row.mapped} bytes'
		}
		lines << ['', 'Mapped slices (exclusive ends)']
		for part in details.mappings {
			relro := if part.relro { ' RELRO' } else { '' }
			lines << '${part.start} – ${part.end}  ${part.permissions}${relro}'
			if part.file_size > 0 {
				lines << '  ${part.file_size} file bytes at 0x${part.file_offset:x}'
			}
			if part.zero_fill > 0 { lines << '  ${part.zero_fill} zero-fill bytes' }
		}
		if details.mappings_total > details.mappings.len {
			lines << 'Showing ${details.mappings.len} of ${details.mappings_total} slices.'
		}
	} else {
		lines << 'Mapping           Unmapped'
	}
	return lines.join('\n')
}

fn (app &Workbench) section_details_panel(frame ui2.Rect) ui2.Element {
	row := app.selected_section() or { return panel(frame, []) }
	view := &app.sections
	ready := !view.busy && view.detail_index == row.index && view.detail_note == ''
	wide := frame.width >= 440
	has_memory := ready && view.details.first_mapped != ''
	mut children := []ui2.Element{}
	if has_memory {
		children << [
			workspace_button('section-start', 'Open Start', ui2.rect(9, 8, 86, 28), false, true),
			workspace_button('section-end', 'Open Last Byte', ui2.rect(101, 8, 108, 28), false, true),
			workspace_button('section-references', 'Find References',
				ui2.rect(if wide { 215 } else { 9 }, if wide { 8 } else { 42 }, 113, 28),
				false, !app.references.busy),
			workspace_button('section-checksums', 'Checksums…',
				ui2.rect(if wide { 334 } else { 128 }, if wide { 8 } else { 42 }, 96, 28),
				false, !app.checksums.busy && row.mapped > row.zero_fill),
		]
	}
	y := if has_memory {
		if wide { 44.0 } else { 78.0 }
	} else {
		1.0
	}
	doc := CodeDocument{ text: if ready { view.details.detail_text() } else { '' } }
	note := if ready {
		''
	} else if view.detail_note != '' {
		view.detail_note
	} else {
		'Reading section details…'
	}
	children << code_panel('section-detail-${app.generation}-${row.index}', 'Section Details',
		ui2.rect(1, y, frame.width - 2, math.max(frame.height - y - 1, 1)), doc, note, false)
	if view.detail_note != '' {
		children << workspace_button('section-retry-details', 'Retry Details',
			ui2.rect(9, 77, 97, 28), false, !view.busy && !view.reading)
	}
	return panel(frame, children)
}

fn (mut app Workbench) sections_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 760
	minimum := if wide { 410.0 } else { 630.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('sections-scroll', frame, workspace_bg, .vertical_only, [
			app.sections_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.sections_contents(frame, wide)
}

fn (mut app Workbench) sections_contents(frame ui2.Rect, wide bool) ui2.Element {
	view := &app.sections
	ready := app.format != '' && !view.busy
	count := view.result.rows.len
	paged := view.result.total > section_page_size
	may_page := ready && view.query == view.applied_query && view.category == view.applied_category
	mut children := [
		label('Memory Sections', 12, 4, frame.width - 24, 28, 15, text_fg, true),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(section_query_id, 'section-search',
				'Filter by name, segment, kind, or start', view.query, ui2.rect(12, 36,
					frame.width - 100, 30), ui2.BoxStyle{ bg: header_bg, radius: 5 },
				ui2.TextStyle{ color: text_fg, size: 13 }, ui2.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Filter sections'
		},
		workspace_button('section-search', 'Search', ui2.rect(frame.width - 80, 36, 68, 30), true,
			ready),
		workspace_button('section-filter:', 'All', ui2.rect(12, 74, 44, 29), view.category == '',
			ready),
		workspace_button('section-filter:mapped', 'Mapped', ui2.rect(62, 74, 67, 29),
			view.category == 'mapped', ready),
		workspace_button('section-filter:unmapped', 'Unmapped', ui2.rect(135, 74, 89, 29),
			view.category == 'unmapped', ready),
	]
	if paged {
		children << [
			workspace_button('section-prev', 'Previous', ui2.rect(frame.width - 144, 109, 72, 28),
				false, may_page && view.cursor > 0),
			workspace_button('section-next', 'Next', ui2.rect(frame.width - 66, 109, 54, 28),
				false, may_page && view.cursor + count < view.result.total),
		]
	}
	summary := if view.busy {
		'Reading sections…'
	} else if view.note != '' {
		view.note
	} else if paged {
		'${view.cursor + 1}–${view.cursor + count} of ${view.result.total} sections'
	} else if count > 0 {
		'${count} ${if count == 1 { 'section' } else { 'sections' }}'
	} else if view.loaded {
		'No sections match these filters.'
	} else {
		app.status
	}
	children << label(summary, 12, 109, frame.width - if paged { 160 } else { 24 },
		28, 12, muted, false)
	if count > 0 {
		top := 144.0
		available := frame.height - top - 12
		list_width := if wide { (frame.width - 34) * 0.38 } else { frame.width - 24 }
		list_height := if wide { available } else { math.min(200.0, available * 0.42) }
		details := if wide {
			ui2.rect(list_width + 22, top, frame.width - list_width - 34, available)
		} else {
			ui2.rect(12, top + list_height + 8, list_width, available - list_height - 8)
		}
		children << app.section_list(ui2.rect(12, top, list_width, list_height))
		children << app.section_details_panel(details)
	}
	return panel(frame, children)
}
