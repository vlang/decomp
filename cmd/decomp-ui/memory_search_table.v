module main

import ui2

const memory_search_filter_id = 'memory-search-filter'

struct MemorySearchTable {
mut:
	text            string
	filter_error    string
	rules           []MemoryColumnRule
	column          MemorySearchColumn
	descending      bool
	loading         bool
	complete        bool
	select_pending  bool
	refresh_pending bool
	refresh_mode    MemoryScanMode
	show_all        bool
	export_path     string
	bulk            []ServiceMemoryBytes
	rows            []ServiceMemoryBytes
}

fn (table &MemorySearchTable) active() bool {
	return !table.loading && (table.show_all || table.customized())
}

fn (table &MemorySearchTable) customized() bool {
	return table.column != .search_order || table.has_filter()
}

fn (table &MemorySearchTable) has_filter() bool {
	return table.text.trim_space() != '' || table.rules.len > 0
}

fn (table &MemorySearchTable) load_requested() bool {
	return table.customized() || table.export_path != '' || table.select_pending || table.refresh_pending
}

fn (view &MemorySearchView) has_bulk_results() bool {
	return view.result.matches.len > 0 || view.previous.len > 0 || view.result.next != ''
		|| (view.table.complete && view.table.bulk.len > 0)
}

fn (view &MemorySearchView) has_selectable_matches() bool {
	return view.visible_matches().len > 0
		|| (!view.table.active() && (view.result.next != '' || view.previous.len > 0))
}

fn (view &MemorySearchView) show_match_table() bool {
	return !view.show_recent && (view.has_bulk_results() || view.table.show_all || view.table.customized()
		|| view.find_order.any(it !in view.removed_matches))
}

fn (mut view MemorySearchView) refresh_match_table() {
	if !view.table.active() { return }
	filter := view.compile_match_filters() or {
		view.fail_match_filter(err.msg())
		return
	}
	defer { filter.release() }
	view.project_match_table(&filter)
}

fn (mut view MemorySearchView) project_match_table(filter &MemorySearchFilters) {
	mut rows := []ServiceMemoryBytes{}
	for row in view.matches_with_directions(view.all_bulk_matches()) {
		matched := filter.row_is_match(row) or {
			view.fail_match_filter(err.msg())
			return
		}
		if matched { rows << row }
	}
	view.table.filter_error = ''
	view.table.rows = ordered_memory_matches(rows, view.table.column, view.table.descending)
	view.keep_visible_match_selection()
}

fn (mut view MemorySearchView) fail_match_filter(message string) {
	view.table.filter_error = message
	view.table.rows = []
	view.selected_matches.clear()
	view.navigation.clear_focus()
}

fn (view &MemorySearchView) all_bulk_matches() []ServiceMemoryBytes {
	return if view.combined {
		view.combined_rows
	} else if view.table.complete {
		view.table.bulk
	} else {
		view.result.matches
	}
}

fn (mut view MemorySearchView) keep_visible_match_selection() {
	if view.focused_match() == '' { view.navigation.clear_focus() }
	if view.selected_matches.len == 0 { return }
	mut selected := map[string]bool{}
	for row in view.visible_matches() {
		if row.address in view.selected_matches {
			selected[row.address] = true
		}
	}
	view.selected_matches = selected
}

fn (mut app Workbench) edit_memory_match_filter(text string) {
	mut view := &app.memory_search
	if view.table.text == text { return }
	view.table.text = text
	app.update_memory_match_table()
}

fn (mut app Workbench) update_memory_match_table() {
	mut view := &app.memory_search
	view.note = ''
	view.scan.note = ''
	ui2.scroll_to_offset(memory_search_list_id, 0)
	if view.table.loading { return }
	if !view.table.active() {
		view.table.filter_error = ''
		view.table.rows = []
		view.keep_visible_match_selection()
		return
	}
	filter := view.compile_match_filters() or {
		view.fail_match_filter(err.msg())
		return
	}
	defer { filter.release() }
	if !app.start_memory_table_load() { view.project_match_table(&filter) }
}

fn (mut app Workbench) start_memory_table_load() bool {
	mut view := &app.memory_search
	if view.combined || view.table.complete || (view.result.next == '' && view.previous.len == 0) {
		return false
	}
	saved := view.bulk_request or { return false }
	view.table.loading = true
	view.busy = true
	app.request_memory_replay_page(saved, '', 0)
	return true
}

fn (mut app Workbench) receive_memory_table_page(update Update) {
	mut view := &app.memory_search
	if update.err != '' || !view.table.load_requested() {
		view.table = MemorySearchTable{}
		view.busy = false
		view.scan.target = ''
		view.note = update.err
		return
	}
	view.table.bulk << update.memory_search.matches
	if saved := view.bulk_request {
		count := view.table.bulk.len
		if saved.memory_limit_reached(count, &update.memory_search) {
			view.limit_reached = true
		} else if update.memory_search.next != '' {
			app.request_memory_replay_page(saved, update.memory_search.next, count)
			return
		}
	}
	view.table.loading = false
	view.table.complete = true
	view.busy = false
	view.highlighted_bulk.clear()
	view.highlights_dirty = true
	if view.table.select_pending {
		view.table.select_pending = false
		view.show_all_memory_matches()
		view.check_all_memory_matches()
		return
	}
	if view.table.refresh_pending {
		app.start_memory_refresh()
		return
	}
	view.refresh_match_table()
	if view.table.export_path != '' {
		path := view.table.export_path
		view.table.export_path = ''
		app.finish_memory_result_csv(path)
	}
}
