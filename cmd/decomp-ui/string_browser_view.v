module main

import math
import ui2

const recovered_strings_list_id = 'recovered-strings-list'
const recovered_string_row_height = 48.0

fn (app &Workbench) recovered_string_item(index int, frame ui2.Rect) ui2.Element {
	browser := &app.string_browser
	row := browser.rows[index]
	active := index == browser.selected
	preview := row.preview_text()
	title := '${row.address}  ·  ${row.encoding_label()}${if row.referenced {
		'  ·  Referenced'
	} else {
		''
	}}'
	return ui2.Element{
		...ui2.button_view('string-row:${index}', frame, ui2.BoxStyle{
			bg: if active { selected_bg } else { panel_bg }
		}, [
			ui2.label('', title, ui2.rect(10, 3, frame.width - 20, 21),
				ui2.TextStyle{ color: if active { accent } else { muted }, size: 11, font_family: ui2.code_editor_font_family() }),
			label(preview, 10, 24, frame.width - 20, 20, 13, text_fg, active),
		])
		enabled:             browser.pending == .idle
		accessibility_label: '${title}, ${preview}'
	}
}

fn (mut app Workbench) scroll_recovered_strings() {
	app.string_browser.scroll = ui2.scroll_offset(recovered_strings_list_id)
	layout := ui2.virtual_list_fixed(app.string_browser.rows.len, recovered_string_row_height, 0) or { return }
	range := layout.range(app.string_browser.viewport, app.string_browser.scroll, 3)
	if range.start != app.string_browser.visible.start || range.end != app.string_browser.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) recovered_strings_list(frame ui2.Rect) ui2.Element {
	layout := ui2.virtual_list_fixed(app.string_browser.rows.len, recovered_string_row_height,
		0) or { panic(err) }
	app.string_browser.viewport = frame.height
	app.string_browser.visible = layout.range(frame.height, app.string_browser.scroll, 3)
	return ui2.virtual_list(
		id:                  recovered_strings_list_id
		frame:               frame
		layout:              layout
		offset:              app.string_browser.scroll
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: 'Recovered strings'
		item:                fn [app] (index int, row ui2.Rect) ui2.Element {
			return app.recovered_string_item(index, row)
		}
	) or { panic(err) }
}

fn (app &Workbench) recovered_string_details(frame ui2.Rect) ui2.Element {
	browser := &app.string_browser
	if browser.selected < 0 {
		return code_panel('recovered-string-empty', 'String Details', frame, CodeDocument{},
			'Select a recovered string.', false)
	}
	row := browser.details
	mut note := if row.referenced { 'Referenced' } else { 'No recovered references' }
	if browser.pending == .details {
		note = 'Loading full string…'
	} else if browser.details_error != '' {
		note = browser.details_error
	}
	length := '${row.length} ${if row.length == 1 { 'byte' } else { 'bytes' }}'
	properties := '${row.encoding_label()}  ·  ${length}  ·  ${if row.writable {
		'Writable'
	} else {
		'Read-only'
	}}'
	return panel(frame, [
		label('String at ${row.address}', 10, 4, frame.width - 20, 28, 14, text_fg, true),
		label(properties, 10, 34, frame.width - 20, 20, 12, muted, false),
		workspace_button('strings-open-memory', 'Open Memory', ui2.rect(10, 59, 98, 29), false, true),
		workspace_button('strings-find-references', 'Find References', ui2.rect(114, 59, 111, 29),
			false, !app.references.busy),
		label(note, 10, 91, frame.width - 20, 22, 12, muted, false),
		ui2.Element{
			...ui2.text_area('string-value-${app.generation}-${row.address}-${row.kind}', row.value,
				ui2.rect(9, 118, frame.width - 18, math.max(frame.height - 126, 1)),
				ui2.BoxStyle{ bg: workspace_bg, radius: 4 },
				ui2.TextStyle{ color: text_fg, size: 13, font_family: ui2.code_editor_font_family() })
			readonly:            true
			accessibility_label: 'Recovered string value'
		},
	])
}

fn (mut app Workbench) string_browser_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 785
	minimum := if wide { 355.0 } else { 580.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('string-browser-scroll', frame, workspace_bg, .vertical_only, [
			app.string_browser_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.string_browser_contents(frame, wide)
}

fn (mut app Workbench) string_browser_contents(frame ui2.Rect, wide bool) ui2.Element {
	browser := &app.string_browser
	ready := app.format != '' && browser.pending == .idle
	paged := browser.total > recovered_strings_page_size
	may_page := ready && browser.query == browser.applied_query
	count := browser.rows.len
	filters_y := 49.0
	referenced_x := if frame.width < 420 { 12.0 } else { 281.0 }
	referenced_y := if frame.width < 420 { 85.0 } else { filters_y }
	summary_y := referenced_y + 39
	list_y := summary_y + 34
	available := frame.height - list_y - 12
	list_width := if wide { (frame.width - 34) * 0.60 } else { frame.width - 24 }
	list_height := if wide { available } else { math.min(240.0, available * 0.44) }
	details := if wide {
		ui2.rect(list_width + 22, list_y, frame.width - list_width - 34, available)
	} else {
		ui2.rect(12, list_y + list_height + 8, list_width, available - list_height - 8)
	}
	mut children := [
		ui2.Element{
			...ui2.text_field_with_change_and_submit(recovered_strings_query_id, 'strings-search',
				'Filter by string text', browser.query, ui2.rect(12, 10, frame.width - 100, 31),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
				ui2.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Filter recovered strings'
		},
		workspace_button('strings-search', 'Search', ui2.rect(frame.width - 80, 10, 68, 31), true, ready),
		workspace_button('strings-all', 'All Encodings', ui2.rect(12, filters_y, 104, 30),
			browser.encoding == .all, ready),
		workspace_button('strings-utf8', 'UTF-8', ui2.rect(122, filters_y, 60, 30),
			browser.encoding == .utf8, ready),
		workspace_button('strings-utf16', 'UTF-16LE', ui2.rect(188, filters_y, 79, 30),
			browser.encoding == .utf16, ready),
		ui2.Element{
			...ui2.checkbox('strings-referenced', 'Referenced only', browser.referenced_only,
				ui2.rect(referenced_x, referenced_y, 125, 28),
				ui2.TextStyle{ color: text_fg, size: 13 })
			enabled: ready
		},
	]
	if paged {
		children << [
			workspace_button('strings-prev', 'Previous', ui2.rect(frame.width - 148, summary_y,
				74, 29), false, may_page && browser.cursor > 0),
			workspace_button('strings-next', 'Next', ui2.rect(frame.width - 68, summary_y,
				56, 29), false, may_page && browser.cursor + count < browser.total),
		]
	}
	summary := if browser.note != '' {
		browser.note
	} else if app.path == '' {
		'Open an executable to browse its strings.'
	} else if paged {
		'${browser.cursor + 1}–${browser.cursor + count} of ${browser.total} strings'
	} else if browser.total == 1 {
		'1 recovered string'
	} else if browser.total > 0 {
		'${browser.total} recovered strings'
	} else if browser.loaded {
		'No recovered strings match these filters.'
	} else {
		app.status
	}
	children << label(summary, 12, summary_y, frame.width - if paged { 163 } else { 24 },
		26, 12, muted, false)
	if count > 0 {
		children << app.recovered_strings_list(ui2.rect(12, list_y, list_width, list_height))
		children << app.recovered_string_details(details)
	}
	return panel(frame, children)
}
