module main

import math
import ui2

const symbol_list_id = 'symbol-browser-results'
const symbol_row_height = 47.0

fn (app &Workbench) symbol_item(index int, frame ui2.Rect) ui2.Element {
	row := app.symbol_browser.rows[index]
	active := index == app.symbol_browser.selected
	mut info := [row.kind_label()]
	if row.location() != '' {
		info << row.location()
	} else if row.forwarder != '' {
		info << 'Forwarded'
	} else if row.address != '' {
		info << row.address
	}
	if row.library != '' { info << row.library }
	metadata := info.join('  ·  ')
	return ui2.Element{
		...ui2.button_view('symbol-row:${index}', frame, ui2.BoxStyle{
			bg: if active { selected_bg } else { panel_bg }
		}, [
			label(row.display_name(), 10, 2, frame.width - 20, 23, 13, text_fg, active),
			ui2.label('', metadata, ui2.rect(10, 25, frame.width - 20, 18),
				ui2.TextStyle{ color: if active { accent } else { muted }, size: 11, font_family: ui2.code_editor_font_family() }),
		])
		enabled:             !app.symbol_browser.busy
		accessibility_label: '${row.display_name()}, ${metadata}'
	}
}

fn (mut app Workbench) scroll_symbols() {
	app.symbol_browser.scroll = ui2.scroll_offset(symbol_list_id)
	layout := ui2.virtual_list_fixed(app.symbol_browser.rows.len, symbol_row_height, 0) or { return }
	range := layout.range(app.symbol_browser.viewport, app.symbol_browser.scroll, 3)
	if range.start != app.symbol_browser.visible.start || range.end != app.symbol_browser.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) symbol_list(frame ui2.Rect) ui2.Element {
	layout := ui2.virtual_list_fixed(app.symbol_browser.rows.len, symbol_row_height, 0) or { panic(err) }
	app.symbol_browser.viewport = frame.height
	app.symbol_browser.visible = layout.range(frame.height, app.symbol_browser.scroll, 3)
	return ui2.virtual_list(
		id:                  symbol_list_id
		frame:               frame
		layout:              layout
		offset:              app.symbol_browser.scroll
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: 'Symbols'
		item:                fn [app] (index int, row ui2.Rect) ui2.Element {
			return app.symbol_item(index, row)
		}
	) or { panic(err) }
}

fn (row WorkbenchSymbol) detail_text() string {
	mut lines := [row.name]
	if row.demangled != '' && row.demangled != row.name { lines << row.demangled }
	lines << ['', 'Kind         ${row.kind_label()}']
	if row.address != '' {
		state := if row.mapped { '' } else { ' (unmapped)' }
		lines << 'Address      ${row.address}${state}'
	}
	if row.size > 0 { lines << 'Size         ${row.size} bytes' }
	if row.binding != '' { lines << 'Binding      ${row.binding}' }
	if row.source != '' { lines << 'Source       ${row.source}' }
	if row.library != '' { lines << 'Library      ${row.library}' }
	if row.version != '' { lines << 'Version      ${row.version}' }
	if row.ordinal > 0 { lines << 'Ordinal      ${row.ordinal}' }
	if row.stub != '' { lines << 'Stub         ${row.stub}' }
	if row.slot != '' { lines << 'Slot         ${row.slot}' }
	if row.forwarder != '' { lines << 'Forwarded to ${row.forwarder}' }
	if row.weak { lines << 'Weak import' }
	if row.delayed { lines << 'Delayed import' }
	return lines.join('\n')
}

fn (app &Workbench) symbol_details(frame ui2.Rect) ui2.Element {
	row := app.selected_symbol() or {
		return code_panel('symbol-details-empty', 'Symbol Details', frame, CodeDocument{},
			'Select a symbol to inspect it.', false)
	}
	ready := !app.symbol_browser.busy
	location := row.location()
	refs := row.reference_location()
	can_show_slot := row.stub_mapped && row.slot_mapped && row.slot != location
	can_annotate := app.data_symbol_address(row) != ''
	stacked := (can_show_slot && frame.width < 317) || (can_annotate && frame.width < 358)
	open_caption := if row.stub_mapped {
		'Open Stub'
	} else if app.function_index(location) >= 0 {
		'Open Code'
	} else {
		'Open Memory'
	}
	mut children := [
		label('Symbol Details', 10, 4, frame.width - 20, 28, 14, text_fg, true),
	]
	if location != '' {
		children << [
			workspace_button('symbols-open', open_caption, ui2.rect(10, 39, 100, 29),
				false, ready),
			workspace_button('symbols-references', 'Find References', ui2.rect(116, 39, 109, 29),
				false, ready && refs != '' && !app.references.busy),
		]
	}
	if can_show_slot {
		children << workspace_button('symbols-slot', 'Open Slot',
			ui2.rect(if stacked { 10 } else { 231 }, if stacked { 75 } else { 39 }, 75, 29),
			false, ready)
	}
	if can_annotate {
		children << workspace_button('symbols-annotate-data', 'Annotate Data…',
			ui2.rect(if stacked { 10 } else { 231 }, if stacked { 75 } else { 39 }, 115, 29),
			false, ready && !app.annotations.busy)
	}
	top := if stacked {
		112.0
	} else if location != '' {
		76.0
	} else {
		38.0
	}
	children << ui2.Element{
		...ui2.text_area('symbol-detail-${app.generation}-${app.symbol_browser.cursor}-${app.symbol_browser.selected}',
			row.detail_text(), ui2.rect(9, top, frame.width - 18, math.max(frame.height - top - 8, 1)),
			ui2.BoxStyle{ bg: workspace_bg, radius: 4 },
			ui2.TextStyle{ color: text_fg, size: 13, font_family: ui2.code_editor_font_family() })
		readonly:            true
		accessibility_label: 'Selected symbol details'
	}
	return panel(frame, children)
}

fn (mut app Workbench) symbol_browser_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 785
	minimum := if wide { 348.0 } else { 570.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('symbol-browser-scroll', frame, workspace_bg, .vertical_only, [
			app.symbol_browser_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.symbol_browser_contents(frame, wide)
}

fn (mut app Workbench) symbol_browser_contents(frame ui2.Rect, wide bool) ui2.Element {
	browser := &app.symbol_browser
	ready := app.format != '' && !browser.busy
	paged := browser.total > symbol_page_size
	may_page := ready && browser.query == browser.applied_query
	count := browser.rows.len
	compact := frame.width < 369
	later_x := if compact { 12.0 } else { 219.0 }
	later_y := if compact { 85.0 } else { 49.0 }
	summary_y := later_y + 37
	list_y := summary_y + 33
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
			...ui2.text_field_with_change_and_submit(symbol_query_id, 'symbols-search',
				'Filter by name, library, or address', browser.query, ui2.rect(12, 10, frame.width - 100, 31),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
				ui2.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Filter symbols'
		},
		workspace_button('symbols-search', 'Search', ui2.rect(frame.width - 80, 10, 68, 31), true, ready),
		workspace_button('symbols-filter:', 'All Symbols', ui2.rect(12, 49, 82, 30),
			browser.category == '', ready),
		workspace_button('symbols-filter:functions', 'Functions', ui2.rect(100, 49, 72, 30),
			browser.category == 'functions', ready),
		workspace_button('symbols-filter:data', 'Data', ui2.rect(178, 49, 35, 30),
			browser.category == 'data', ready),
		workspace_button('symbols-filter:imports', 'Imports', ui2.rect(later_x, later_y, 65, 30),
			browser.category == 'imports', ready),
		workspace_button('symbols-filter:exports', 'Exports', ui2.rect(later_x + 71, later_y, 65, 30),
			browser.category == 'exports', ready),
	]
	if paged {
		children << [
			workspace_button('symbols-prev', 'Previous', ui2.rect(frame.width - 148, summary_y, 74, 29),
				false, may_page && browser.cursor > 0),
			workspace_button('symbols-next', 'Next', ui2.rect(frame.width - 68, summary_y, 56, 29),
				false, may_page && browser.cursor + count < browser.total),
		]
	}
	summary := if browser.note != '' {
		browser.note
	} else if app.path == '' {
		'Open an executable to browse its symbols.'
	} else if paged {
		'${browser.cursor + 1}–${browser.cursor + count} of ${browser.total} symbols'
	} else if browser.total == 1 {
		'1 symbol'
	} else if browser.total > 0 {
		'${browser.total} symbols'
	} else if browser.loaded {
		'No symbols match these filters.'
	} else {
		app.status
	}
	children << label(summary, 12, summary_y, frame.width - if paged { 163 } else { 24 },
		26, 12, muted, false)
	if count > 0 {
		children << app.symbol_list(ui2.rect(12, list_y, list_width, list_height))
		children << app.symbol_details(details)
	}
	return panel(frame, children)
}
