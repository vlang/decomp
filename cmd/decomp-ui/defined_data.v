module main

import math
import ui2

const defined_data_query_id = 'defined-data-query'
const defined_data_list_id = 'defined-data-results'
const defined_data_page_size = 100
const defined_data_row_height = 46.0

struct DefinedDataRow {
	address   string
	size      u64
	kind      string
	name      string
	type_name string @[json: 'type']
	alignment u64
}

struct DefinedDataPage {
	rows  []DefinedDataRow
	total int
}

struct DefinedDataComponent {
	name      string
	offset    u64
	size      u64
	type_name string @[json: 'type']
	value     string
}

struct DefinedDataDetails {
	row                  DefinedDataRow
	section              string
	file_offset          string
	file_bytes           u64
	comment              string
	bytes                string
	preview_length       int
	components           []DefinedDataComponent
	components_truncated bool
	import_name          string
	import_library       string
	target               JumpLocation
	target_kind          string
}

struct DefinedDataView {
mut:
	query            string
	applied_query    string
	category         string
	applied_category string
	cursor           int
	result           DefinedDataPage
	selected         int = -1
	details          DefinedDataDetails
	loaded           bool
	busy             bool
	reading          bool
	note             string
	detail_note      string
	scroll           f64
	viewport         f64
	visible          ui2.VirtualListRange
}

fn (app &Workbench) selected_defined_data() ?DefinedDataRow {
	index := app.defined_data.selected
	rows := app.defined_data.result.rows
	if index < 0 || index >= rows.len { return none }
	return rows[index]
}

fn (mut app Workbench) request_defined_data(cursor int) {
	if app.format == '' || app.defined_data.busy { return }
	app.defined_data.busy = true
	app.defined_data.note = ''
	app.requests <- ServiceRequest{
		op:       'data_page'
		grep:     app.defined_data.query
		category: app.defined_data.category
		cursor:   cursor
		limit:    defined_data_page_size
	}
}

fn (mut app Workbench) request_defined_data_details() {
	view := &app.defined_data
	if view.reading || view.detail_note != '' || view.busy { return }
	row := app.selected_defined_data() or { return }
	if view.details.row.address == row.address { return }
	app.defined_data.reading = true
	app.requests <- ServiceRequest{ op: 'data_details', address: row.address }
}

fn (mut app Workbench) select_defined_data(index int) {
	if app.defined_data.selected != index {
		app.defined_data.selected = index
		app.defined_data.details = DefinedDataDetails{}
		app.defined_data.detail_note = ''
	}
	app.request_defined_data_details()
}

fn (mut app Workbench) receive_defined_data(update Update) {
	app.defined_data.busy = false
	if update.err != '' {
		app.defined_data.note = update.err
		app.discard_result_selection(.defined_data)
		return
	}
	if update.defined_data.total > 0 && update.cursor >= update.defined_data.total {
		app.request_defined_data(0)
		return
	}
	app.defined_data.loaded = true
	app.defined_data.applied_query = app.defined_data.query
	app.defined_data.applied_category = app.defined_data.category
	app.defined_data.cursor = update.cursor
	app.defined_data.result = update.defined_data
	app.defined_data.selected = -1
	app.defined_data.details = DefinedDataDetails{}
	app.defined_data.detail_note = ''
	app.defined_data.scroll = 0
	ui2.scroll_to_offset(defined_data_list_id, 0)
	app.restore_result_selection(.defined_data)
	if app.defined_data.selected < 0 && update.defined_data.rows.len > 0 {
		app.select_defined_data(0)
	}
}

fn (mut app Workbench) receive_defined_data_details(update Update) {
	app.defined_data.reading = false
	row := app.selected_defined_data() or { return }
	if row.address == update.address {
		app.defined_data.details = update.data_details
		app.defined_data.detail_note = update.err
	} else if app.page == .defined_data {
		app.request_defined_data_details()
	}
}

fn (mut app Workbench) show_defined_data() {
	app.page = .defined_data
	if app.defined_data.loaded {
		app.request_defined_data_details()
	} else {
		app.request_defined_data(0)
	}
}

fn (mut app Workbench) handle_defined_data_event(event string) bool {
	if event == 'workspace-defined-data' && app.page == .memory {
		app.show_defined_data()
		return true
	}
	if app.page != .defined_data || !event.starts_with('defined-data-') { return false }
	view := &app.defined_data
	if view.busy { return true }
	match event {
		defined_data_query_id { app.defined_data.query = ui2.text(defined_data_query_id) }
		'defined-data-search' { app.request_defined_data(0) }
		'defined-data-prev' {
			if view.cursor > 0 {
				app.request_defined_data(math.max(0, view.cursor - defined_data_page_size))
			}
		}
		'defined-data-next' {
			next := view.cursor + view.result.rows.len
			if next < view.result.total { app.request_defined_data(next) }
		}
		'defined-data-memory', 'defined-data-references', 'defined-data-annotate' {
			row := app.selected_defined_data() or { return true }
			if event == 'defined-data-memory' {
				app.open_memory_at(row.address)
			} else if event == 'defined-data-references' && !app.references.busy {
				app.show_incoming_references(row.address)
			} else if event == 'defined-data-annotate' && !app.annotations.busy
				&& app.function_index(row.address) < 0 {
				app.show_data_annotations(row.address)
			}
		}
		'defined-data-target' {
			target := view.details.target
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
			if event.starts_with('defined-data-filter:') {
				app.defined_data.category = event.all_after(':')
				app.request_defined_data(0)
			} else if event.starts_with('defined-data-row:') {
				index := event.all_after(':').int()
				if index >= 0 && index < view.result.rows.len { app.select_defined_data(index) }
			} else {
				return false
			}
		}
	}
	return true
}
