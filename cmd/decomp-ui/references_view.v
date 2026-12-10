module main

import math
import ui

const reference_list_id = 'reference-site-list'
const reference_row_height = 48.0

fn (app &Workbench) reference_site_item(index int, frame ui.Rect) ui.Element {
	row := app.references.rows[index]
	selected := index == app.references.selected
	target := row.target_location()
	destination := if target != '' { '   →   ${target}' } else { '' }
	title := '${row.address}${destination}'
	mut details := [row.kind]
	if row.symbol != '' {
		details << if row.library != '' { '${row.library} / ${row.symbol}' } else { row.symbol }
	}
	if row.slot_address != '' && row.target_address != '' {
		details << 'slot ${row.slot_address}'
	}
	if case_index := row.case_index {
		details << 'case ${case_index}'
	}
	if row.width > 0 {
		details << '${row.width} bits'
	}
	if row.function_address != '' {
		details << 'function ${row.function_address}'
	}
	subtitle := details.join('  ·  ')
	return ui.Element{
		...ui.button_view('reference-row:${index}', frame, ui.BoxStyle{
			bg: if selected { selected_bg } else { panel_bg }
		}, [
			label(title, 10, 3, frame.width - 20, 22, 13, if selected { accent } else { text_fg }, true),
			label(subtitle, 10, 25, frame.width - 20, 18, 12, muted, false),
		])
		enabled:             !app.references.busy
		accessibility_label: '${title}, ${subtitle}'
	}
}

fn (mut app Workbench) scroll_reference_sites() {
	app.references.scroll = ui.scroll_offset(reference_list_id)
	layout := ui.virtual_list_fixed(app.references.rows.len, reference_row_height, 0) or {
		return
	}
	next := layout.range(app.references.viewport, app.references.scroll, 3)
	if next.start != app.references.visible.start || next.end != app.references.visible.end {
		ui.request_refresh()
	}
}

fn (mut app Workbench) references_panel(frame ui.Rect) ui.Element {
	if frame.height < 280 {
		content := app.reference_contents(ui.rect(0, 0, frame.width, 280))
		return ui.scroll('reference-controls-scroll', frame, panel_bg, [content])
	}
	return app.reference_contents(frame)
}

fn (mut app Workbench) reference_contents(frame ui.Rect) ui.Element {
	view := &app.references
	ready := app.format != '' && !view.busy
	rows := view.rows
	site := app.selected_reference() or { ReferenceSite{} }
	source_available := ready && site.function_address != ''
	target_available := ready && site.target_location() != ''
	target_action := if target_available && app.target_function(site) < 0 {
		'Open Memory'
	} else {
		'Open Target'
	}
	mut children := [
		workspace_button('reference-to', 'Incoming', ui.rect(12, 9, 79, 30),
			view.direction == .to, ready),
		workspace_button('reference-from', 'At Address', ui.rect(97, 9, 86, 30),
			view.direction == .from, ready),
		workspace_button('reference-function', 'In Function', ui.rect(189, 9, 88, 30),
			view.direction == .function, ready),
		ui.Element{
			...ui.text_field_with_change_and_submit(reference_address_id, 'reference-search',
				'Image address, e.g. 0x401000', view.address, ui.rect(12, 47, frame.width - 103, 30),
				ui.BoxStyle{ bg: header_bg, radius: 5 }, ui.TextStyle{ color: text_fg, size: 13 },
				ui.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Image address'
		},
		workspace_button('reference-search', 'Find', ui.rect(frame.width - 80, 47, 68, 30), true,
			ready && view.address.trim_space() != ''),
		workspace_button('reference-open-source', 'Open Source', ui.rect(12, 86, 91, 30), false,
			source_available),
		workspace_button('reference-open-target', target_action, ui.rect(109, 86, 91, 30), false,
			target_available),
		workspace_button('reference-pivot', 'Find Uses', ui.rect(206, 86, 71, 30), false,
			ready && site.target_location() != ''),
	]
	paged := view.total > reference_page_size
	if paged {
		children << [
			workspace_button('reference-prev', 'Previous', ui.rect(frame.width - 150, 124, 74, 26),
				false, ready && view.cursor > 0),
			workspace_button('reference-next', 'Next', ui.rect(frame.width - 69, 124, 57, 26),
				false, ready && view.cursor + rows.len < view.total),
		]
	}
	note := if app.path == '' {
		'Open an executable to view references.'
	} else if view.note != '' {
		view.note
	} else if paged {
		'${view.cursor + 1}–${view.cursor + rows.len} of ${view.total}'
	} else if view.total == 1 {
		'1 reference'
	} else if view.total > 0 {
		'${view.total} references'
	} else {
		'Enter an address to find references.'
	}
	children << label(note, 12, 123, frame.width - if paged { 169 } else { 24 }, 28, 13, muted, false)
	if rows.len > 0 {
		layout := ui.virtual_list_fixed(rows.len, reference_row_height, 0) or { panic(err) }
		app.references.viewport = math.max(frame.height - 164, 1)
		app.references.visible = layout.range(view.viewport, view.scroll, 3)
		children << ui.virtual_list(
			id:                  reference_list_id
			frame:               ui.rect(11, 154, frame.width - 22, view.viewport)
			layout:              layout
			offset:              view.scroll
			theme:               ui.ComponentTheme{ background: panel_bg }
			accessibility_label: 'Recovered references'
			item:                fn [app] (index int, item_frame ui.Rect) ui.Element {
				return app.reference_site_item(index, item_frame)
			}
		) or { panic(err) }
	}
	return panel(frame, children)
}
