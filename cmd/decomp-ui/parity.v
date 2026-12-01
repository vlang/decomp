module main

import json2
import os
import strconv
import strings
import time
import ui2

enum WorkbenchPage {
	code
	instruction_info
	annotations
	comments
	function_tags
	types
	control_flow
	call_tree
	references
	memory
	debug_memory
	sections
	checksums
	defined_data
	relocations
	memory_search
	program_text
	scalars
	strings
	symbols
	program_diff
	function_comparison
	transfer
	bookmarks
}

struct ProgramDiffView {
mut:
	target   string
	relative bool
	details  bool = true
	projects bool
	busy     bool
	note     string
	document CodeDocument
	revision int
	results  chan DiffResult = chan DiffResult{cap: 1}
}

struct DiffResult {
	text string
	err  string
}

struct Bookmark {
	address  string
	kind     string @[json: 'type']
	category string
	comment  string
}

struct BookmarksView {
mut:
	busy     bool
	loaded   bool
	note     string
	rows     []Bookmark
	selected int = -1
	address  string
	kind     string = 'Note'
	category string
	comment  string
	scroll   f64
	viewport f64
	visible  ui2.VirtualListRange
	results  chan BookmarkResult = chan BookmarkResult{cap: 1}
}

struct BookmarkResult {
	rows   []Bookmark
	action string
	mark   Bookmark
	err    string
}

fn has_workbench_project(path string) bool {
	return path != '' && os.is_file(os.join_path('${path}.fdproj', 'project.toml'))
}

fn (mut app Workbench) reset_parity_views() {
	app.program_diff = ProgramDiffView{}
	app.reset_function_comparison()
	app.transfer = TransferView{}
	app.bookmarks = BookmarksView{}
	if app.page == .bookmarks {
		app.load_bookmarks()
	}
}

fn (mut app Workbench) set_diff_target(path string) {
	if app.program_diff.busy || app.transfer.job != .idle || !os.is_file(path) {
		return
	}
	app.program_diff.target = os.abs_path(path)
	app.program_diff.projects = false
	app.transfer = TransferView{}
	app.reset_function_comparison()
	app.clear_diff_result()
	if app.page == .function_comparison { app.start_function_matching() }
}

fn (mut app Workbench) clear_diff_result() {
	app.program_diff.document = CodeDocument{}
	app.program_diff.note = ''
	app.program_diff.revision++
}

fn (app &Workbench) diff_projects_available() bool {
	return has_workbench_project(app.path) && has_workbench_project(app.program_diff.target)
}

fn (app &Workbench) diff_args() []string {
	mut args := ['diff', app.path, app.program_diff.target, '--json']
	if app.program_diff.relative {
		args << '--relative'
	}
	if app.program_diff.details {
		args << ['--references', '--stack-references', '--register-references', '--instructions',
			'--data']
	}
	if app.program_diff.projects {
		args << '--projects'
	}
	return args
}

fn (mut app Workbench) choose_diff_target() {
	if app.path == '' || app.program_diff.busy || app.transfer.job != .idle {
		return
	}
	if !ui2.file_dialog_supported() {
		if app.page == .transfer {
			app.transfer.note = 'Drop the destination executable onto this tab.'
		} else {
			app.program_diff.note = 'Drop the second executable onto this tab.'
		}
		return
	}
	title := if app.page == .transfer {
		'Choose destination executable'
	} else {
		'Choose executable to compare'
	}
	paths := ui2.open_file_dialog(title: title)
	if paths.len > 0 {
		app.set_diff_target(paths[0])
	}
}

fn (mut app Workbench) compare_programs() {
	if app.path == '' || app.program_diff.target == '' || app.program_diff.busy || app.transfer.job != .idle {
		return
	}
	app.clear_diff_result()
	app.program_diff.busy = true
	app.program_diff.note = 'Comparing programs…'
	spawn compare_programs_worker(app.cli, app.diff_args(), app.program_diff.results)
}

fn compare_programs_worker(cli string, args []string, results chan DiffResult) {
	output := run_parity_command(cli, args) or {
		results <- DiffResult{ err: err.msg() }
		ui2.request_refresh()
		return
	}
	report := format_diff_report(output) or {
		results <- DiffResult{ err: 'Invalid Program Diff report: ${err.msg()}' }
		ui2.request_refresh()
		return
	}
	results <- DiffResult{ text: report }
	ui2.request_refresh()
}

fn (mut app Workbench) new_bookmark() {
	app.bookmarks.selected = -1
	app.bookmarks.address = if app.selected >= 0 { app.functions[app.selected].address } else { '' }
	app.bookmarks.kind = 'Note'
	app.bookmarks.category = ''
	app.bookmarks.comment = ''
}

fn (mut app Workbench) select_bookmark(index int) {
	if index < 0 || index >= app.bookmarks.rows.len || app.bookmarks.busy {
		return
	}
	mark := app.bookmarks.rows[index]
	app.bookmarks.selected = index
	app.bookmarks.address = mark.address
	app.bookmarks.kind = mark.kind
	app.bookmarks.category = mark.category
	app.bookmarks.comment = mark.comment
}

fn (mut app Workbench) load_bookmarks() {
	if app.bookmarks.busy || app.path == '' {
		return
	}
	app.bookmarks.loaded = false
	if !has_workbench_project(app.path) {
		app.bookmarks.note = 'Create a project next to this executable to save bookmarks.'
		return
	}
	app.run_bookmark_action('list')
}

fn (mut app Workbench) run_bookmark_action(action string) {
	if app.path == '' || app.bookmarks.busy {
		return
	}
	if action == 'init' && (has_workbench_project(app.path) || app.format == '') {
		return
	}
	if action in ['set', 'remove'] && !app.bookmarks.loaded {
		return
	}
	if action == 'remove' && app.bookmarks.selected < 0 {
		return
	}
	mark := Bookmark{
		address:  app.bookmarks.address.trim_space()
		kind:     app.bookmarks.kind
		category: app.bookmarks.category
		comment:  app.bookmarks.comment
	}
	if action == 'set' && (mark.address == '' || mark.kind.trim_space() == '') {
		app.bookmarks.note = 'Enter an address and type for the bookmark.'
		return
	}
	app.bookmarks.busy = true
	app.bookmarks.note = match action {
		'init' { 'Creating project…' }
		'set' { 'Saving bookmark…' }
		'remove' { 'Removing bookmark…' }
		else { 'Loading bookmarks…' }
	}
	spawn bookmarks_worker(app.cli, app.path, action, mark, app.bookmarks.results)
}

fn edit_bookmark_args(path string, action string, mark Bookmark) []string {
	mut args := ['bookmark', path, action, '--address', mark.address, '--type', mark.kind, '--category',
		mark.category]
	if action == 'set' {
		args << ['--comment', mark.comment]
	}
	return args
}

fn bookmark_action(cli string, path string, action string, mark Bookmark) ![]Bookmark {
	match action {
		'init' { run_parity_command(cli, ['project', 'init', path])! }
		'set', 'remove' { run_parity_command(cli, edit_bookmark_args(path, action, mark))! }
		else {}
	}
	output := run_parity_command(cli, ['bookmark', path, 'list', '--json'])!
	return json2.decode[[]Bookmark](output)
}

fn bookmarks_worker(cli string, path string, action string, mark Bookmark, results chan BookmarkResult) {
	rows := bookmark_action(cli, path, action, mark) or {
		results <- BookmarkResult{ action: action, err: err.msg() }
		ui2.request_refresh()
		return
	}
	results <- BookmarkResult{ rows: rows, action: action, mark: mark }
	ui2.request_refresh()
}

// Read both pipes as the child runs so large diff reports cannot fill a pipe.
fn run_parity_command(cli string, args []string) !string {
	return run_parity_command_with_cancel(cli, args, none)
}

fn run_parity_command_with_cancel(cli string, args []string, cancel ?chan bool) !string {
	mut process := os.new_process(cli)
	process.set_args(args)
	process.set_redirect_stdio()
	process.create_no_window = true
	process.run()
	defer {
		if process.is_alive() {
			process.signal_kill()
		}
		process.wait()
		process.close()
	}
	mut output := strings.new_builder(4096)
	mut diagnostic := strings.new_builder(256)
	for {
		if stop := cancel {
			if cancelled(stop) { return error('Analysis cancelled') }
		}
		out := process.stdout_read()
		err := process.stderr_read()
		output.write_string(out)
		if diagnostic.len < 4096 {
			diagnostic.write_string(err)
		}
		if output.len > 64 * 1024 * 1024 {
			return error('Result exceeds the workbench display limit.')
		}
		if out == '' && err == '' {
			if !process.is_alive() {
				// The process can close after a read missed its last write.
				last_out := process.stdout_read()
				last_err := process.stderr_read()
				if last_out == '' && last_err == '' {
					break
				}
				output.write_string(last_out)
				diagnostic.write_string(last_err)
			} else {
				time.sleep(10 * time.millisecond)
			}
		}
	}
	if process.code != 0 {
		message := diagnostic.str().trim_space()
		return error(if message == '' { 'decomp exited (status ${process.code})' } else { message })
	}
	return output.str()
}

fn (mut app Workbench) collect_parity_updates() {
	app.collect_transfer_updates()
	app.collect_function_comparison()
	app.collect_function_tags()
	mut diff := DiffResult{}
	if app.program_diff.results.try_pop(mut diff) == .success {
		app.program_diff.busy = false
		app.program_diff.note = diff.err
		app.program_diff.document = CodeDocument{ text: diff.text }
	}
	mut bookmarks := BookmarkResult{}
	if app.bookmarks.results.try_pop(mut bookmarks) == .success {
		app.bookmarks.busy = false
		if bookmarks.err != '' {
			app.discard_result_selection(.bookmarks)
			app.bookmarks.note = bookmarks.err
			return
		}
		had_selection := app.bookmarks.selected >= 0
		app.bookmarks.rows = bookmarks.rows
		app.bookmarks.loaded = true
		app.bookmarks.selected = -1
		if bookmarks.action == 'set' {
			// The CLI canonicalizes addresses when returning the list.
			address := normalized_bookmark_address(bookmarks.mark.address)
			for index, row in app.bookmarks.rows {
				if row.address == address && row.kind == bookmarks.mark.kind
					&& row.category == bookmarks.mark.category {
					app.select_bookmark(index)
					break
				}
			}
		} else if bookmarks.action == 'remove' || had_selection || app.bookmarks.address == '' {
			app.new_bookmark()
		}
		app.restore_result_selection(.bookmarks)
		app.bookmarks.note = match bookmarks.action {
			'init' { 'Project created.' }
			'set' { 'Bookmark saved.' }
			'remove' { 'Bookmark removed.' }
			else { '' }
		}
	}
}

fn normalized_bookmark_address(address string) string {
	value := strconv.parse_uint(address, 0, 64) or { return '' }
	return '0x${value:x}'
}

fn (mut app Workbench) handle_parity_event(event string) bool {
	match event {
		'workspace-code' { app.page = .code }
		'workspace-diff' { app.page = .program_diff }
		'workspace-bookmarks' {
			app.page = .bookmarks
			if !app.bookmarks.loaded {
				app.load_bookmarks()
			}
		}
		'diff-target' { app.choose_diff_target() }
		'diff-run' { app.compare_programs() }
		'diff-relative', 'diff-details', 'diff-projects' {
			if !app.program_diff.busy {
				match event {
					'diff-relative' { app.program_diff.relative = !app.program_diff.relative }
					'diff-details' { app.program_diff.details = !app.program_diff.details }
					else {
						app.program_diff.projects = !app.program_diff.projects && app.diff_projects_available()
					}
				}
				app.clear_diff_result()
			}
		}
		'bookmark-init' { app.run_bookmark_action('init') }
		'bookmark-reload' { app.load_bookmarks() }
		'bookmark-new' { app.new_bookmark() }
		'bookmark-save' { app.run_bookmark_action('set') }
		'bookmark-remove' { app.run_bookmark_action('remove') }
		'bookmark-address' { app.bookmarks.address = ui2.text(event) }
		'bookmark-type' { app.bookmarks.kind = ui2.text(event) }
		'bookmark-category' { app.bookmarks.category = ui2.text(event) }
		'bookmark-comment' { app.bookmarks.comment = ui2.text(event) }
		else {
			if !event.starts_with('bookmark-row:') {
				return false
			}
			app.select_bookmark(event.all_after(':').int())
		}
	}
	return true
}
