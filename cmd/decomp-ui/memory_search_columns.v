module main

import json2
import os
import ui2

const memory_search_column_order = [MemorySearchColumn.address, .bytes, .value, .label, .unit]
const memory_search_column_preference = 'memory-search-columns.json'

struct MemorySearchColumnPreferences {
mut:
	order  []MemorySearchColumn
	hidden []MemorySearchColumn
}

fn (prefs &MemorySearchColumnPreferences) ordered() []MemorySearchColumn {
	return if prefs.order.len == 0 { memory_search_column_order } else { prefs.order }
}

fn (prefs &MemorySearchColumnPreferences) visible() []MemorySearchColumn {
	return prefs.ordered().filter(it !in prefs.hidden)
}

fn (prefs &MemorySearchColumnPreferences) valid() bool {
	order := prefs.ordered()
	return order.len == memory_search_column_order.len && memory_search_column_order.all(it in order)
		&& prefs.hidden.all(it in order) && prefs.visible().len > 0
}

fn (column MemorySearchColumn) title() string {
	return match column {
		.address { 'Address' }
		.bytes { 'Bytes' }
		.value { 'Match value' }
		.label { 'Label' }
		.unit { 'Code unit' }
		.search_order { '' }
	}
}

fn (mut app Workbench) load_memory_search_columns() {
	path := os.join_path(app.preference_dir, memory_search_column_preference)
	data := os.read_file(path) or { return }
	prefs := json2.decode[MemorySearchColumnPreferences](data) or { return }
	if prefs.valid() { app.memory_search.columns = prefs }
}

fn (app &Workbench) save_memory_search_columns() ! {
	if app.preference_dir == '' { return }
	os.mkdir_all(app.preference_dir, mode: 0o700)!
	path := os.join_path(app.preference_dir, memory_search_column_preference)
	write_memory_search_file(path, json2.encode(app.memory_search.columns,
		escape_unicode: true
		time_as_unix:   true
	))!
}

fn (mut app Workbench) handle_memory_columns(event string) bool {
	mut view := &app.memory_search
	if event == 'memory-search-columns' {
		if view.show_match_table() { view.show_columns = !view.show_columns }
		return true
	}
	if !view.show_columns || !view.show_match_table() { return false }
	if event == 'memory-search-reset-columns' {
		view.columns = MemorySearchColumnPreferences{}
	} else {
		action := event.all_before(':')
		if action !in ['memory-search-column-toggle', 'memory-search-column-earlier',
			'memory-search-column-later'] {
			return false
		}
		column := MemorySearchColumn.from(event.all_after(':')) or { return true }
		if action == 'memory-search-column-toggle' {
			if column in view.columns.hidden {
				view.columns.hidden = view.columns.hidden.filter(it != column)
			} else if view.columns.visible().len > 1 {
				view.columns.hidden << column
				if view.table.column == column {
					view.table.column = .search_order
					view.table.descending = false
					app.update_memory_match_table()
				}
			} else {
				return true
			}
		} else {
			if view.columns.order.len == 0 {
				view.columns.order = memory_search_column_order.clone()
			}
			index := view.columns.order.index(column)
			offset := if action == 'memory-search-column-earlier' { -1 } else { 1 }
			target := index + offset
			if index < 0 || target < 0 || target >= view.columns.order.len { return true }
			view.columns.order[index], view.columns.order[target] = view.columns.order[target], view.columns.order[index]
		}
	}
	ui2.scroll_to_offset(memory_search_list_id, 0)
	app.save_memory_search_columns() or {
		view.note = 'Could not save result column settings.'
	}
	return true
}
