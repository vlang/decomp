module main

import math
import os

const memory_search_auto_selection_preference = 'memory-search-auto-selection'

struct MemorySearchRegions {
	loaded_blocks bool
	file_bytes    bool
}

fn (mut view MemorySearchView) use_selection(selection []MemorySelection) {
	if selection.len > 0 {
		if view.selection_scope.len == 0 {
			view.manual_regions = MemorySearchRegions{
				loaded_blocks: view.loaded_blocks
				file_bytes:    view.file_bytes
			}
		}
		view.loaded_blocks = selection.any(!it.file)
		view.file_bytes = selection.any(it.file)
	} else if regions := view.manual_regions {
		view.loaded_blocks = regions.loaded_blocks
		view.file_bytes = regions.file_bytes
		view.manual_regions = none
	}
	view.selection_scope = selection
	view.query_edited()
}

fn (mut app Workbench) sync_memory_search_selection() {
	mut view := &app.memory_search
	selection := app.memory.selected_ranges()
	if selection == view.memory_selection { return }
	view.memory_selection = selection
	if view.auto_selection { view.use_selection(selection) }
}

fn (mut app Workbench) load_memory_search_auto_selection() {
	path := os.join_path(app.preference_dir, memory_search_auto_selection_preference)
	setting := os.read_file(path) or { return }
	app.memory_search.auto_selection = setting.trim_space() != 'off'
}

fn (app &Workbench) save_memory_search_auto_selection() ! {
	if app.preference_dir == '' { return }
	os.mkdir_all(app.preference_dir, mode: 0o700)!
	path := os.join_path(app.preference_dir, memory_search_auto_selection_preference)
	write_memory_search_file(path, if app.memory_search.auto_selection { 'on\n' } else { 'off\n' })!
}

fn (mut app Workbench) toggle_memory_search_auto_selection() {
	mut view := &app.memory_search
	view.auto_selection = !view.auto_selection
	if view.auto_selection {
		selection := app.memory.selected_ranges()
		view.memory_selection = selection
		if selection.len > 0 { view.use_selection(selection) }
	}
	app.save_memory_search_auto_selection() or {
		view.note = 'Could not save the automatic selection preference.'
	}
}

fn (mut view MemorySearchView) add_find_match(hit ServiceMemoryBytes) {
	if hit.address !in view.find_matches {
		view.find_order << hit.address
	}
	view.find_matches[hit.address] = hit
	view.removed_matches.delete(hit.address)
	view.highlights_dirty = true
	view.find_highlight = hit.address
	view.find_from = hit.address
	view.note = 'Found a match at ${hit.address}.'
	view.refresh_match_table()
}

fn (view &MemorySearchView) match_is_visible(address string) bool {
	if view.table.active() { return view.table.rows.any(it.address == address) }
	return address !in view.removed_matches
		&& (address in view.find_matches || view.result.matches.any(it.address == address))
}

fn (view &MemorySearchView) visible_matches() []ServiceMemoryBytes {
	if view.table.active() { return view.table.rows }
	return view.matches_with_directions(view.result.matches)
}

fn (view &MemorySearchView) matches_with_directions(bulk []ServiceMemoryBytes) []ServiceMemoryBytes {
	mut matches := []ServiceMemoryBytes{}
	if view.find_highlight != '' {
		matches << view.find_matches[view.find_highlight]
	}
	for i := view.find_order.len - 1; i >= 0; i-- {
		address := view.find_order[i]
		if address != view.find_highlight && address !in view.removed_matches {
			matches << view.find_matches[address]
		}
	}
	for hit in bulk {
		if hit.address !in view.find_matches && hit.address !in view.removed_matches {
			matches << hit
		}
	}
	return matches
}

fn (mut view MemorySearchView) handle_match_selection(event string) bool {
	if view.show_recent { return false }
	match event {
		'memory-search-select-all' {
			matches := view.visible_matches()
			clear := view.selected_matches.len == matches.len
			view.selected_matches.clear()
			if !clear {
				for hit in matches {
					view.selected_matches[hit.address] = true
				}
			}
		}
		'memory-search-remove-selected' {
			if view.selected_matches.len == 0 { return true }
			for address, _ in view.selected_matches {
				view.removed_matches[address] = true
				if address == view.navigation.focused { view.navigation.clear_focus() }
				if address == view.find_highlight {
					view.find_highlight = ''
				}
			}
			view.selected_matches.clear()
			view.note = ''
			view.scan.note = ''
			view.highlights_dirty = true
			view.refresh_match_table()
		}
		else {
			if !event.starts_with('memory-search-select:') { return false }
			address := event.all_after(':')
			if address in view.selected_matches {
				view.selected_matches.delete(address)
			} else if view.match_is_visible(address) {
				view.selected_matches[address] = true
			}
		}
	}
	return true
}

fn (mut app Workbench) select_all_memory_matches() {
	mut view := &app.memory_search
	if !view.show_match_table() || !view.has_selectable_matches() { return }
	if !view.table.active() && (view.result.next != '' || view.previous.len > 0) {
		view.table.select_pending = true
		if app.start_memory_table_load() { return }
		view.table.select_pending = false
		view.show_all_memory_matches()
	}
	view.check_all_memory_matches()
}

fn (mut view MemorySearchView) show_all_memory_matches() {
	view.table.show_all = true
	view.refresh_match_table()
}

fn (mut view MemorySearchView) check_all_memory_matches() {
	view.selected_matches.clear()
	for hit in view.visible_matches() {
		view.selected_matches[hit.address] = true
	}
}

fn (view &MemorySearchView) selected_match_ranges() []MemorySelection {
	mut hits := []MemorySelection{cap: view.selected_matches.len}
	for hit in view.visible_matches() {
		if hit.address !in view.selected_matches { continue }
		if range := hit.memory_range() { hits << range }
	}
	return coalesce_memory_selections(mut hits)
}

fn (hit &ServiceMemoryBytes) memory_range() ?MemorySelection {
	location := parse_memory_location(hit.address)?
	if hit.length <= 0 || u64(hit.length) > ~u64(0) - location.address { return none }
	return MemorySelection{
		start: location.address
		end:   location.address + u64(hit.length)
		file:  location.file
	}
}

fn coalesce_memory_selections(mut hits []MemorySelection) []MemorySelection {
	hits.sort_with_compare(fn (a &MemorySelection, b &MemorySelection) int {
		if a.file != b.file { return if a.file { 1 } else { -1 } }
		if a.start == b.start { return 0 }
		return if a.start < b.start { -1 } else { 1 }
	})
	mut ranges := []MemorySelection{cap: hits.len}
	for hit in hits {
		if ranges.len > 0 && hit.file == ranges.last().file && hit.start <= ranges.last().end {
			ranges[ranges.len - 1].end = math.max(ranges.last().end, hit.end)
		} else {
			ranges << hit
		}
	}
	return ranges
}

fn (mut app Workbench) select_memory_matches() {
	if app.memory_search.show_recent { return }
	ranges := app.memory_search.selected_match_ranges()
	if ranges.len == 0 { return }
	app.page = .memory
	app.memory.selection_anchor = none
	app.memory.match_selection = ranges
	app.inspect_memory_space(ranges[0].start, ranges[0].file)
}
