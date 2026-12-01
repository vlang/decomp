module main

import ui2

const program_text_input_id = 'program-text-query'
const program_text_list_id = 'program-text-results'
const program_text_page_size = 100

struct ProgramTextHit {
	address          string
	function_address string
	kind             string
	text             string
}

struct ServiceProgramText {
	matches []ProgramTextHit
	total   int
}

struct ProgramTextView {
mut:
	query            string
	category         string
	match_case       bool
	function_only    bool
	function_address string
	cursor           int
	result           ServiceProgramText
	busy             bool
	note             string
}

fn (mut view ProgramTextView) clear_results() {
	view.result = ServiceProgramText{}
	view.cursor = 0
	view.note = ''
	view.function_address = ''
}

fn (mut app Workbench) request_program_text(cursor int) {
	if app.format == '' || app.program_text.busy || app.program_text.query.trim_space() == '' {
		return
	}
	app.program_text.busy = true
	app.requests <- ServiceRequest{
		op:         'search_text'
		grep:       app.program_text.query
		category:   app.program_text.category
		address:    app.program_text.function_address
		match_case: app.program_text.match_case
		cursor:     cursor
		limit:      program_text_page_size
	}
}

fn (mut app Workbench) receive_program_text(update Update) {
	if !app.program_text.busy { return }
	app.program_text.busy = false
	app.program_text.note = update.err
	if update.err != '' { return }
	app.program_text.cursor = update.cursor
	app.program_text.result = update.program_text
	if update.program_text.total == 0 {
		app.program_text.note = 'No matching text.'
	}
	ui2.scroll_to_offset(program_text_list_id, 0)
}

fn (mut app Workbench) open_program_text_hit(hit ProgramTextHit) {
	index := app.function_index(hit.function_address)
	if hit.kind == 'data-comment' {
		app.show_data_annotations(hit.address)
	} else if index < 0 {
		app.open_memory_at(hit.address)
	} else if hit.kind == 'function-comment' {
		app.select_function(index)
		app.show_annotations('')
	} else {
		app.open_reference_location(index, hit.address)
	}
}

fn (mut app Workbench) show_program_text() {
	app.page = .program_text
	app.account_picker = ui2.SelectState{}
	app.model_picker = ui2.SelectState{}
	ui2.after(0.015, fn () {
		if workbench.page == .program_text && !workbench.program_text.busy && !workbench.go_to.open {
			ui2.focus(program_text_input_id)
		}
	})
}

fn (mut app Workbench) handle_program_text_event(event string) bool {
	if event == 'workspace-program-text' {
		app.show_program_text()
		return true
	}
	if app.page != .program_text || !event.starts_with('program-text-') { return false }
	if app.program_text.busy { return true }
	match event {
		program_text_input_id {
			query := ui2.text(program_text_input_id)
			if query != app.program_text.query {
				app.program_text.query = query
				app.program_text.clear_results()
			}
		}
		'program-text-match-case' {
			app.program_text.match_case = !app.program_text.match_case
			app.program_text.clear_results()
		}
		'program-text-function-only' {
			app.program_text.function_only = !app.program_text.function_only
			app.program_text.clear_results()
		}
		'program-text-run' {
			if app.program_text.function_only && app.selected < 0 { return true }
			app.program_text.clear_results()
			if app.program_text.function_only {
				app.program_text.function_address = app.selected_function_address()
			}
			app.request_program_text(0)
		}
		'program-text-prev' {
			if app.program_text.cursor > 0 {
				app.request_program_text(app.program_text.cursor - program_text_page_size)
			}
		}
		'program-text-next' {
			next := app.program_text.cursor + app.program_text.result.matches.len
			if next < app.program_text.result.total {
				app.request_program_text(next)
			}
		}
		else {
			if event.starts_with('program-text-category:') {
				app.program_text.category = event.all_after(':')
				app.program_text.clear_results()
			} else if event.starts_with('program-text-hit:') {
				index := event.all_after(':').int()
				if index >= 0 && index < app.program_text.result.matches.len {
					app.open_program_text_hit(app.program_text.result.matches[index])
				}
			} else {
				return false
			}
		}
	}
	return true
}
