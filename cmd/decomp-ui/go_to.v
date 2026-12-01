module main

import ui2

const go_to_input_id = 'go-to-query'
const go_to_recent_limit = 8

struct JumpLocation {
	address          string
	function_address string
	name             string
}

struct JumpResults {
	matches []JumpLocation
	total   int
}

struct GoToQuery {
	text           string
	ignore_case    bool
	dynamic_labels bool
}

struct GoToView {
mut:
	open           bool
	pending        bool
	query          string
	submitted      string
	results        JumpResults
	selected       int
	note           string
	nearby         bool
	ignore_case    bool
	dynamic_labels bool
	show_recent    bool
	unit_kind      string = 'instruction'
	origin         NavigationPoint
}

fn (mut app Workbench) open_go_to() {
	if app.go_to.open || app.format == '' || app.annotations.busy || app.project_types.refreshing_project()
		|| app.analysis_overrides.refreshing_project() {
		return
	}
	app.go_to = GoToView{
		open:           true
		pending:        app.go_to.pending
		unit_kind:      app.go_to.unit_kind
		ignore_case:    app.go_to.ignore_case
		dynamic_labels: app.go_to.dynamic_labels
		origin:         app.go_to_origin()
	}
	app.account_picker = ui2.SelectState{}
	app.model_picker = ui2.SelectState{}
	ui2.after(0.015, fn () { ui2.focus(go_to_input_id) })
}

fn (mut app Workbench) close_go_to() {
	app.go_to = GoToView{
		pending:        app.go_to.pending
		unit_kind:      app.go_to.unit_kind
		ignore_case:    app.go_to.ignore_case
		dynamic_labels: app.go_to.dynamic_labels
	}
}

fn (app &Workbench) go_to_origin() NavigationPoint {
	origin := app.navigation_point()
	if address := app.caret_instruction() {
		return NavigationPoint{ ...origin, address: address }
	}
	return origin
}

fn go_to_start(origin &NavigationPoint) string {
	return if origin.address == '' { origin.function } else { origin.address }
}

fn (mut app Workbench) set_go_to_mode(nearby bool) {
	if !app.go_to.open || app.go_to.pending || app.go_to.nearby == nearby { return }
	origin := app.go_to_origin()
	app.go_to = GoToView{
		open:           true
		nearby:         nearby
		unit_kind:      app.go_to.unit_kind
		ignore_case:    app.go_to.ignore_case
		dynamic_labels: app.go_to.dynamic_labels
		origin:         origin
		query:          if nearby { go_to_start(&origin) } else { '' }
	}
	ui2.after(0.015, fn () { ui2.focus(go_to_input_id) })
}

fn (mut app Workbench) submit_nearby(direction string) {
	query := app.go_to.query.trim_space()
	if !app.go_to.nearby || query == '' || app.go_to.pending { return }
	app.go_to.pending = true
	app.go_to.submitted = query
	app.requests <- ServiceRequest{
		op:       'navigate_unit'
		address:  query
		category: app.go_to.unit_kind
		scope:    direction
	}
}

fn (mut app Workbench) edit_go_to(query string) {
	if query == app.go_to.query { return }
	app.go_to.query = query
	app.go_to.clear_results()
}

fn (mut view GoToView) clear_results() {
	view.submitted = ''
	view.results = JumpResults{}
	view.selected = 0
	view.note = ''
	view.show_recent = false
}

fn (mut app Workbench) recall_go_to(index int) {
	if !app.go_to.show_recent || app.go_to.pending || index < 0 || index >= app.go_to_recent.len {
		return
	}
	entry := app.go_to_recent[index]
	app.go_to.query = entry.text
	app.go_to.ignore_case = entry.ignore_case
	app.go_to.dynamic_labels = entry.dynamic_labels
	app.go_to.clear_results()
	ui2.after(0.015, fn () { ui2.focus(go_to_input_id) })
}

fn (mut app Workbench) remember_go_to() {
	if app.go_to.nearby || app.go_to.submitted == '' { return }
	entry := GoToQuery{
		text:           app.go_to.submitted
		ignore_case:    app.go_to.ignore_case
		dynamic_labels: app.go_to.dynamic_labels
	}
	mut recent := [entry]
	for older in app.go_to_recent {
		if recent.len == go_to_recent_limit { break }
		if older != entry { recent << older }
	}
	app.go_to_recent = recent
}

fn (mut app Workbench) submit_go_to() {
	view := &app.go_to
	query := view.query.trim_space()
	if query == '' || view.pending { return }
	app.go_to.show_recent = false
	if view.submitted == query && view.results.matches.len > 0 {
		app.jump_to_location(view.results.matches[view.selected])
		return
	}
	app.go_to.pending = true
	app.go_to.submitted = query
	app.go_to.note = 'Finding location…'
	app.requests <- ServiceRequest{
		op:             'go_to'
		name:           query
		address:        go_to_start(&view.origin)
		ignore_case:    view.ignore_case
		dynamic_labels: view.dynamic_labels
	}
}

fn (mut app Workbench) receive_go_to(update Update) {
	app.go_to.pending = false
	if !app.go_to.open || app.go_to.submitted != update.query { return }
	if update.err != '' {
		app.go_to.note = update.err
		return
	}
	if update.jump_results.total == 1 && update.jump_results.matches.len == 1 {
		before := if app.go_to.nearby || app.go_to.origin.address != '' {
			app.go_to.origin
		} else {
			app.navigation_point()
		}
		app.jump_to_location(update.jump_results.matches[0])
		app.history.record(before, app.navigation_point())
		return
	}
	app.go_to.results = update.jump_results
	app.go_to.selected = 0
	app.go_to.note = if update.jump_results.total > update.jump_results.matches.len {
		'Showing ${update.jump_results.matches.len} of ${update.jump_results.total} matching addresses.'
	} else {
		'Select one of ${update.jump_results.total} matching addresses.'
	}
	ui2.after(0.015, fn () { ui2.focus(go_to_input_id) })
}

fn (mut app Workbench) jump_to_location(location JumpLocation) {
	if location.function_address != '' {
		index := app.function_index(location.function_address)
		if index < 0 {
			app.go_to.note = 'The owning function is unavailable.'
			return
		}
		app.open_reference_location(index, location.address)
	} else {
		app.open_memory_at(location.address)
	}
	app.remember_go_to()
	app.close_go_to()
}

fn (mut app Workbench) handle_go_to_event(event string) bool {
	if event == 'go-to-open' {
		app.open_go_to()
		return true
	}
	if event == 'go-to-units-open' {
		app.open_go_to()
		app.set_go_to_mode(true)
		return true
	}
	if !app.go_to.open { return false }
	match event {
		go_to_input_id {
			if !app.go_to.nearby || !app.go_to.pending { app.edit_go_to(ui2.text(go_to_input_id)) }
		}
		'go-to-submit' { app.submit_go_to() }
		'go-to-units' { app.set_go_to_mode(true) }
		'go-to-address' { app.set_go_to_mode(false) }
		'go-to-next' { app.submit_nearby('next') }
		'go-to-previous' { app.submit_nearby('previous') }
		'go-to-ignore-case' {
			if !app.go_to.nearby && !app.go_to.pending {
				app.go_to.ignore_case = !app.go_to.ignore_case
				app.go_to.clear_results()
			}
		}
		'go-to-dynamic-labels' {
			if !app.go_to.nearby && !app.go_to.pending {
				app.go_to.dynamic_labels = !app.go_to.dynamic_labels
				app.go_to.clear_results()
			}
		}
		'go-to-recent' {
			if !app.go_to.nearby && !app.go_to.pending && app.go_to_recent.len > 0 {
				app.go_to.show_recent = !app.go_to.show_recent
			}
		}
		'go-to-close' { app.close_go_to() }
		else {
			if event.starts_with('go-to-recent:') {
				app.recall_go_to(event.all_after(':').int())
			} else if event.starts_with('go-to-unit:') && app.go_to.nearby && !app.go_to.pending {
				app.go_to.unit_kind = event.all_after(':')
				app.go_to.note = ''
			} else if event.starts_with('go-to-match:') {
				index := event.all_after(':').int()
				if index >= 0 && index < app.go_to.results.matches.len {
					app.jump_to_location(app.go_to.results.matches[index])
				}
			}
		}
	}
	return true
}

fn (mut app Workbench) handle_go_to_key(event ui2.KeyEvent) bool {
	if event.alt || event.cmd || event.ctrl { return false }
	match event.code {
		.escape {
			if app.go_to.show_recent { app.go_to.show_recent = false } else { app.close_go_to() }
		}
		.tab { ui2.focus(go_to_input_id) }
		.up, .down {
			count := app.go_to.results.matches.len
			if count > 0 {
				delta := if event.code == .down { 1 } else { -1 }
				app.go_to.selected = (app.go_to.selected + delta + count) % count
				ui2.scroll_to_rect('go-to-results', 0, f64(app.go_to.selected) * go_to_row_height,
					1, go_to_row_height)
			}
		}
		.enter, .kp_enter {
			action := if app.go_to.nearby {
				if event.shift { 'go-to-previous' } else { 'go-to-next' }
			} else {
				'go-to-submit'
			}
			app.handle_workbench_event(action)
		}
		else { return false }
	}
	return true
}
