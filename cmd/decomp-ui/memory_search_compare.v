module main

import encoding.csv
import os
import strconv
import ui2

const memory_compare_list_id = 'memory-search-comparison-rows'
const memory_compare_select_prefix = 'memory-search-compare-row:'

struct MemoryComparisonView {
	target  string
	rows    []ServiceMemoryBytes
	skipped int
	mode    MemoryScanMode
mut:
	selected int = -1
}

fn (mut app Workbench) choose_memory_compare_target() {
	if app.format == '' || !app.memory_search.has_selectable_matches() || !ui2.file_dialog_supported() {
		return
	}
	paths := ui2.open_file_dialog(title: 'Compare memory matches to an executable')
	if paths.len > 0 { app.compare_memory_to(paths[0]) }
}

fn (mut app Workbench) compare_memory_to(path string) {
	if !os.is_file(path) {
		app.memory_search.scan.note = 'Choose a readable executable to compare.'
		return
	}
	app.request_memory_read(app.memory_search.scan.mode, os.abs_path(path))
}

fn (mut app Workbench) handle_memory_comparison_event(event string) bool {
	mut comparison := &app.memory_search.comparison
	match event {
		'memory-search-compare-back' {
			app.memory_search.comparison = MemoryComparisonView{}
		}
		'memory-search-compare-open-source', 'memory-search-compare-open-target' {
			if comparison.selected < 0 || comparison.selected >= comparison.rows.len { return true }
			row := comparison.rows[comparison.selected]
			if event == 'memory-search-compare-open-source' {
				app.open_memory_at(row.address)
			} else {
				app.open_memory_compare_target(comparison.target, row.target_address)
			}
		}
		'memory-search-compare-export' {
			if comparison.rows.len > 0 && ui2.file_dialog_supported() {
				paths := ui2.save_file_dialog(
					title:    'Export Memory Comparison'
					filename: os.file_name(comparison.target) + '-memory-comparison.csv'
					filters:  [ui2.FileDialogFilter{ name: 'CSV', extensions: ['csv'] }]
				)
				if paths.len > 0 {
					app.export_memory_comparison(paths[0])
				}
			}
		}
		else {
			if !event.starts_with(memory_compare_select_prefix) { return false }
			index := strconv.atoi(event.all_after(':')) or { return true }
			if index >= 0 && index < comparison.rows.len {
				comparison.selected = index
			}
		}
	}
	return true
}

fn (mut app Workbench) open_memory_compare_target(path string, address string) {
	if !os.is_file(path) {
		app.status = 'The comparison executable is unavailable.'
		return
	}
	mut process := os.new_process(os.executable())
	process.set_args([path, '--address', address])
	process.run()
	if process.err != '' {
		app.status = 'Could not open comparison executable. ${process.err}'
		process.close()
		return
	}
	spawn wait_for_memory_compare_target(mut process)
}

fn wait_for_memory_compare_target(mut process os.Process) {
	process.wait()
	process.close()
}

fn memory_comparison_records(rows []ServiceMemoryBytes) !string {
	mut writer := csv.new_writer()
	writer.write(['Source address', 'Source bytes', 'Target address', 'Target bytes'])!
	for row in rows {
		prior := ServiceMemoryBytes{ hex: row.previous_hex, length: row.length }
		writer.write([row.address, prior.result_cell(.bytes), row.target_address,
			row.result_cell(.bytes)])!
	}
	return writer.str()
}

fn (mut app Workbench) export_memory_comparison(path string) {
	data := memory_comparison_records(app.memory_search.comparison.rows) or {
		app.status = 'Could not format the memory comparison.'
		return
	}
	write_memory_search_file(path, data) or {
		app.status = 'Could not export the memory comparison. ${err.msg()}'
		return
	}
	app.status = 'Exported memory comparison to ${path}.'
}
