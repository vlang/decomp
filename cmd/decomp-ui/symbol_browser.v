module main

import ui2

const symbol_query_id = 'symbol-query'
const symbol_page_size = 200

struct WorkbenchSymbol {
	name        string
	demangled   string
	kind        string
	address     string
	mapped      bool
	size        u64
	source      string
	binding     string
	library     string
	version     string
	ordinal     u32
	slot        string
	slot_mapped bool
	stub        string
	stub_mapped bool
	forwarder   string
	weak        bool
	delayed     bool
}

struct ServiceSymbols {
	symbols []WorkbenchSymbol
	total   int
}

struct SymbolBrowser {
mut:
	query          string
	applied_query  string
	applied_cursor int
	category       string
	loaded         bool
	busy           bool
	rows           []WorkbenchSymbol
	total          int
	cursor         int
	selected       int = -1
	note           string
	scroll         f64
	viewport       f64
	visible        ui2.VirtualListRange
}

fn (row WorkbenchSymbol) location() string {
	if row.stub_mapped {
		return row.stub
	}
	if row.slot_mapped {
		return row.slot
	}
	return if row.mapped { row.address } else { '' }
}

fn (row WorkbenchSymbol) reference_location() string {
	return if row.slot_mapped { row.slot } else { row.location() }
}

fn (app &Workbench) data_symbol_address(row WorkbenchSymbol) string {
	if row.kind == 'object' && row.mapped && app.function_index(row.address) < 0 {
		return row.address
	}
	return ''
}

fn (row WorkbenchSymbol) kind_label() string {
	return if row.kind == 'object' { 'Data' } else { row.kind.capitalize() }
}

fn (row WorkbenchSymbol) display_name() string {
	return if row.demangled != '' { row.demangled } else { row.name }
}

fn (mut app Workbench) request_symbols_page(cursor int) {
	if app.format == '' || app.symbol_browser.busy {
		return
	}
	app.symbol_browser.busy = true
	app.symbol_browser.applied_query = app.symbol_browser.query
	app.symbol_browser.applied_cursor = cursor
	app.symbol_browser.note = 'Finding symbols…'
	if cursor == 0 {
		app.symbol_browser.rows = []
		app.symbol_browser.total = 0
		app.symbol_browser.cursor = 0
		app.symbol_browser.selected = -1
	}
	app.requests <- ServiceRequest{
		op:       'symbols_page'
		name:     app.symbol_browser.query
		category: app.symbol_browser.category
		cursor:   cursor
		limit:    symbol_page_size
	}
}

fn (mut app Workbench) receive_symbols_page(update Update) {
	app.symbol_browser.busy = false
	app.symbol_browser.loaded = true
	app.symbol_browser.note = update.err
	if update.err != '' {
		app.discard_result_selection(.symbols)
		return
	}
	app.symbol_browser.rows = update.symbol_results.symbols
	app.symbol_browser.total = update.symbol_results.total
	app.symbol_browser.cursor = update.cursor
	app.symbol_browser.selected = if app.symbol_browser.rows.len > 0 { 0 } else { -1 }
	app.restore_result_selection(.symbols)
	app.symbol_browser.scroll = 0
	ui2.scroll_to_offset(symbol_list_id, 0)
}

fn (app &Workbench) selected_symbol() ?WorkbenchSymbol {
	index := app.symbol_browser.selected
	if index < 0 || index >= app.symbol_browser.rows.len {
		return none
	}
	return app.symbol_browser.rows[index]
}

fn (mut app Workbench) open_symbol_location(location string) {
	index := app.function_index(location)
	if index >= 0 {
		app.open_reference_location(index, location)
	} else if location != '' {
		app.open_memory_at(location)
	}
}

fn (mut app Workbench) handle_symbol_event(event string) bool {
	match event {
		'workspace-symbols' {
			app.page = .symbols
			if !app.symbol_browser.loaded {
				app.request_symbols_page(0)
			}
		}
		symbol_query_id { app.symbol_browser.query = ui2.text(symbol_query_id) }
		'symbols-search' { app.request_symbols_page(0) }
		'symbols-prev', 'symbols-next' {
			if app.symbol_browser.query == app.symbol_browser.applied_query {
				delta := if event == 'symbols-next' { symbol_page_size } else { -symbol_page_size }
				cursor := app.symbol_browser.cursor + delta
				if cursor >= 0 && cursor < app.symbol_browser.total {
					app.request_symbols_page(cursor)
				}
			}
		}
		'symbols-open', 'symbols-slot', 'symbols-references' {
			if !app.symbol_browser.busy {
				if row := app.selected_symbol() {
					match event {
						'symbols-open' { app.open_symbol_location(row.location()) }
						'symbols-slot' {
							if row.slot_mapped { app.open_memory_at(row.slot) }
						}
						else {
							location := row.reference_location()
							if location != '' { app.show_incoming_references(location) }
						}
					}
				}
			}
		}
		'symbols-annotate-data' {
			if !app.symbol_browser.busy {
				if row := app.selected_symbol() {
					app.show_data_annotations(app.data_symbol_address(row))
				}
			}
		}
		else {
			if event.starts_with('symbols-filter:') {
				if !app.symbol_browser.busy {
					app.symbol_browser.category = event.all_after(':')
					app.request_symbols_page(0)
				}
			} else if event.starts_with('symbol-row:') {
				index := event.all_after(':').int()
				if !app.symbol_browser.busy && index >= 0 && index < app.symbol_browser.rows.len {
					app.symbol_browser.selected = index
				}
			} else {
				return false
			}
		}
	}
	return true
}
