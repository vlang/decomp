module main

import ui2

const relocations_query_id = 'relocations-query'
const relocations_list_id = 'relocations-results'
const relocation_page_size = 100
const relocation_row_height = 48.0

struct RelocationRow {
	index           int
	address         string
	mapped          bool
	source          string
	type_name       string @[json: 'type']
	type_id         ?u32
	status          string
	width           u64
	file_offset     string
	original_bytes  string
	addend          ?i64
	symbol          string
	library         string
	target          string
	target_location JumpLocation
}

struct RelocationPage {
	rows  []RelocationRow
	total int
}

struct RelocationsView {
mut:
	query            string
	category         string
	applied_query    string
	applied_category string
	cursor           int
	result           RelocationPage
	selected         int = -1
	loaded           bool
	busy             bool
	note             string
	scroll           f64
	viewport         f64
	visible          ui2.VirtualListRange
}

fn (app &Workbench) selected_relocation() ?RelocationRow {
	view := &app.relocations
	if view.selected < 0 || view.selected >= view.result.rows.len { return none }
	return view.result.rows[view.selected]
}

fn (mut app Workbench) request_relocations(cursor int) {
	if app.format == '' || app.relocations.busy { return }
	app.relocations.busy = true
	app.relocations.note = ''
	app.requests <- ServiceRequest{
		op:       'relocations_page'
		grep:     app.relocations.query
		category: app.relocations.category
		cursor:   cursor
		limit:    relocation_page_size
	}
}

fn (mut app Workbench) receive_relocations(update Update) {
	app.relocations.busy = false
	if update.err != '' {
		app.relocations.note = update.err
		app.discard_result_selection(.relocations)
		return
	}
	app.relocations.loaded = true
	app.relocations.applied_query = app.relocations.query
	app.relocations.applied_category = app.relocations.category
	app.relocations.result = update.relocations
	app.relocations.cursor = update.cursor
	app.relocations.selected = if update.relocations.rows.len > 0 { 0 } else { -1 }
	app.relocations.scroll = 0
	ui2.scroll_to_offset(relocations_list_id, 0)
	app.restore_result_selection(.relocations)
}

fn (mut app Workbench) show_relocations() {
	app.page = .relocations
	if !app.relocations.loaded { app.request_relocations(0) }
}

fn (mut app Workbench) handle_relocations_event(event string) bool {
	if event == 'workspace-relocations' && app.page == .memory {
		app.show_relocations()
		return true
	}
	if app.page != .relocations || !event.starts_with('relocations-') { return false }
	view := &app.relocations
	if view.busy { return true }
	match event {
		relocations_query_id { app.relocations.query = ui2.text(relocations_query_id) }
		'relocations-search' { app.request_relocations(0) }
		'relocations-prev' {
			if view.cursor > 0 { app.request_relocations(view.cursor - relocation_page_size) }
		}
		'relocations-next' {
			next := view.cursor + view.result.rows.len
			if next < view.result.total { app.request_relocations(next) }
		}
		'relocations-memory', 'relocations-references' {
			row := app.selected_relocation() or { return true }
			if row.mapped {
				if event == 'relocations-memory' {
					app.open_memory_at(row.address)
				} else if !app.references.busy {
					app.show_incoming_references(row.address)
				}
			}
		}
		'relocations-target' {
			row := app.selected_relocation() or { return true }
			target := row.target_location
			if target.address != '' {
				index := app.function_index(target.function_address)
				if index >= 0 {
					app.open_reference_location(index, target.address)
				} else {
					app.open_memory_at(target.address)
				}
			}
		}
		else {
			if event.starts_with('relocations-filter:') {
				app.relocations.category = event.all_after(':')
				app.request_relocations(0)
			} else if event.starts_with('relocations-row:') {
				index := event.all_after(':').int()
				if index >= 0 && index < view.result.rows.len { app.relocations.selected = index }
			} else {
				return false
			}
		}
	}
	return true
}
