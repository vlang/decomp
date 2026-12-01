module main

import ui2

const scalar_min_id = 'scalar-minimum'
const scalar_max_id = 'scalar-maximum'
const scalar_rows_id = 'scalar-results'
const scalar_page_size = 100

struct ScalarHit {
	address          string
	function_address string
	function_name    string
	data_address     string
	operand          int
	kind             string
	width            int
	hex              string
	signed           string
	unsigned         string
	text             string
}

struct ServiceScalars {
	matches []ScalarHit
	total   int
}

struct ScalarSearchView {
mut:
	minimum          string
	maximum          string
	signed           bool
	width            int
	category         string
	function_only    bool
	function_address string
	cursor           int
	result           ServiceScalars
	busy             bool
	note             string
}

fn (mut view ScalarSearchView) clear_results() {
	view.result = ServiceScalars{}
	view.cursor = 0
	view.function_address = ''
	view.note = ''
}

fn (mut app Workbench) request_scalars(cursor int) {
	view := &app.scalars
	app.requests <- ServiceRequest{
		op:               'search_scalars'
		minimum:          view.minimum
		maximum:          view.maximum
		signed:           view.signed
		width:            view.width
		category:         view.category
		function_address: view.function_address
		cursor:           cursor
		limit:            scalar_page_size
	}
	app.scalars.busy = true
}

fn (mut app Workbench) receive_scalars(update Update) {
	if !app.scalars.busy { return }
	app.scalars.busy = false
	app.scalars.note = update.err
	if update.err != '' { return }
	app.scalars.result = update.scalars
	app.scalars.cursor = update.cursor
	if update.scalars.total == 0 { app.scalars.note = 'No matching scalars.' }
	ui2.scroll_to_offset(scalar_rows_id, 0)
}

fn (mut app Workbench) handle_scalar_event(event string) bool {
	if event == 'workspace-scalars' {
		app.page = .scalars
		ui2.after(0.015, fn () {
			if workbench.page == .scalars && !workbench.scalars.busy && !workbench.go_to.open {
				ui2.focus(scalar_min_id)
			}
		})
		return true
	}
	if app.page != .scalars || !event.starts_with('scalar-') { return false }
	if app.scalars.busy { return true }
	match event {
		scalar_min_id, scalar_max_id {
			minimum := ui2.text(scalar_min_id)
			maximum := ui2.text(scalar_max_id)
			if minimum != app.scalars.minimum || maximum != app.scalars.maximum {
				app.scalars.minimum = minimum
				app.scalars.maximum = maximum
				app.scalars.clear_results()
			}
		}
		'scalar-signed', 'scalar-unsigned' {
			signed := event == 'scalar-signed'
			if signed != app.scalars.signed {
				app.scalars.signed = signed
				app.scalars.clear_results()
			}
		}
		'scalar-function' {
			app.scalars.function_only = !app.scalars.function_only
			app.scalars.clear_results()
		}
		'scalar-search' {
			if app.format == '' || app.scalars.minimum.trim_space() == ''
				|| (app.scalars.function_only && app.selected < 0) {
				return true
			}
			app.scalars.clear_results()
			if app.scalars.function_only {
				app.scalars.function_address = app.selected_function_address()
			}
			app.request_scalars(0)
		}
		'scalar-previous' {
			if app.scalars.cursor > 0 {
				app.request_scalars(app.scalars.cursor - scalar_page_size)
			}
		}
		'scalar-next' {
			next := app.scalars.cursor + app.scalars.result.matches.len
			if next < app.scalars.result.total { app.request_scalars(next) }
		}
		else {
			if event.starts_with('scalar-category:') {
				category := event.all_after(':')
				if category != app.scalars.category {
					app.scalars.category = category
					if category == 'data' { app.scalars.function_only = false }
					app.scalars.clear_results()
				}
			} else if event.starts_with('scalar-width:') {
				width := event.all_after(':').int()
				if width != app.scalars.width {
					app.scalars.width = width
					app.scalars.clear_results()
				}
			} else if event.starts_with('scalar-hit:') || event.starts_with('scalar-info:') {
				index := event.all_after(':').int()
				if index >= 0 && index < app.scalars.result.matches.len {
					hit := &app.scalars.result.matches[index]
					if hit.data_address != '' {
						app.open_memory_at(hit.address)
					} else if event.starts_with('scalar-info:') {
						app.show_instruction_info(hit.address, hit.function_address)
					} else {
						app.open_reference_location(app.function_index(hit.function_address), hit.address)
					}
				}
			}
		}
	}
	return true
}
