module main

import encoding.csv
import os
import rand
import ui2

fn (hit &ServiceMemoryBytes) result_cell(column MemorySearchColumn) string {
	return match column {
		.address { hit.address }
		.bytes {
			bytes := memory_search_hex_text(hit.hex, hit.hex.len / 2)
			if hit.length > hit.hex.len / 2 { '${bytes} …' } else { bytes }
		}
		.value { hit.value }
		.label { hit.context.label }
		.unit { hit.context.unit }
		.search_order { '' }
	}
}

fn memory_result_records(rows []ServiceMemoryBytes, columns []MemorySearchColumn, delimiter u8, header bool) !string {
	mut writer := csv.new_writer(delimiter: delimiter)
	if header { writer.write(columns.map(it.title()))! }
	for row in rows {
		writer.write(columns.map(row.result_cell(it)))!
	}
	return writer.str()
}

fn write_memory_search_file(path string, data string) ! {
	temp := os.join_path(os.dir(path), '.decomp-${rand.uuid_v4()}.tmp')
	defer { os.rm(temp) or {} }
	os.write_file(temp, data)!
	os.mv(temp, path)!
}

fn (view &MemorySearchView) checked_matches() []ServiceMemoryBytes {
	return view.visible_matches().filter(it.address in view.selected_matches)
}

fn (mut app Workbench) handle_memory_result_export(event string) bool {
	if event !in ['memory-search-copy-rows', 'memory-search-export-csv'] { return false }
	view := &app.memory_search
	if !view.show_match_table() { return true }
	if event == 'memory-search-copy-rows' {
		rows := if view.selected_matches.len > 0 {
			view.checked_matches()
		} else {
			address := view.navigation.focused
			view.visible_matches().filter(it.address == address)
		}
		if rows.len == 0 { return true }
		text := memory_result_records(rows, view.columns.visible(), `\t`, false) or {
			app.status = 'Could not format the selected rows.'
			return true
		}
		app.status = if ui2.set_clipboard_text(text.trim_string_right('\n')) {
			'Copied ${rows.len} memory search ${if rows.len == 1 { 'row' } else { 'rows' }}.'
		} else {
			'Could not copy memory search rows.'
		}
	} else if view.has_selectable_matches() && ui2.file_dialog_supported() {
		paths := ui2.save_file_dialog(
			title:    'Export Memory Search Results'
			filename: os.file_name(app.path) + '-memory-search.csv'
			filters:  [ui2.FileDialogFilter{ name: 'CSV', extensions: ['csv'] }]
		)
		if paths.len > 0 { app.start_memory_result_csv(paths[0]) }
	}
	return true
}

fn (mut app Workbench) start_memory_result_csv(path string) {
	if !app.memory_search.table.active() && app.memory_search.selected_matches.len == 0 {
		app.memory_search.table.export_path = path
		if app.start_memory_table_load() { return }
		app.memory_search.table.export_path = ''
	}
	app.finish_memory_result_csv(path)
}

fn (mut app Workbench) finish_memory_result_csv(path string) {
	view := &app.memory_search
	rows := if view.selected_matches.len > 0 {
		view.checked_matches()
	} else if view.table.active() {
		view.table.rows
	} else {
		view.matches_with_directions(view.all_bulk_matches())
	}
	if rows.len == 0 {
		app.status = 'No memory search rows to export.'
		return
	}
	data := memory_result_records(rows, view.columns.visible(), `,`, true) or {
		app.status = 'Could not format the search results.'
		return
	}
	write_memory_search_file(path, data) or {
		app.status = 'Could not export memory search results. ${err.msg()}'
		return
	}
	app.status = 'Exported ${rows.len} memory search ${if rows.len == 1 { 'row' } else { 'rows' }} to ${path}.'
}
