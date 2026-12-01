module main

import os

const memory_search_seed_preference = 'memory-search-fill-from-selection'
const memory_search_seed_limit = 9

struct MemorySearchSeed {
	page     MemoryPage
	file     bool
	revision int
mut:
	requested bool
}

fn (mut view MemorySearchView) prepare_selection_seed(ranges []MemorySelection) {
	if !view.seed_from_range || view.pattern != '' || ranges.len != 1 { return }
	range := ranges[0]
	if range.end <= range.start || range.end - range.start > memory_search_seed_limit { return }
	view.clear_preview()
	view.selection_seed = MemorySearchSeed{
		page:     MemoryPage{ start: range.start, length: int(range.end - range.start) }
		file:     range.file
		revision: view.preview_revision
	}
	view.hide_search = false
}

fn (mut app Workbench) request_memory_search_seed() {
	mut view := &app.memory_search
	seed := view.selection_seed or { return }
	if seed.revision != view.preview_revision {
		view.selection_seed = none
		return
	}
	if app.format == '' || view.busy || seed.requested { return }
	if app.requests.try_push(ServiceRequest{
		op:           'bytes'
		address:      memory_location(seed.page.start, seed.file)
		length:       seed.page.length
		cursor:       seed.revision
		seed_pattern: true
	}) == .success {
		view.selection_seed = MemorySearchSeed{ ...seed, requested: true }
	}
}

fn (mut app Workbench) receive_memory_search_seed(update Update) {
	mut view := &app.memory_search
	seed := view.selection_seed or { return }
	if seed.revision != update.cursor { return }
	view.selection_seed = none
	if app.page != .memory_search || view.pattern != '' || seed.revision != view.preview_revision {
		return
	}
	if update.err != '' {
		view.note = update.err
		return
	}
	bytes := decode_memory_space_page(update.memory_bytes, seed.page, seed.file) or {
		view.note = err.msg()
		return
	}
	view.pattern = memory_search_hex_text(bytes.hex(), bytes.len)
	view.encoding = .hex
	view.query_edited()
	view.clear_preview()
}

fn (mut app Workbench) load_memory_search_selection_seed() {
	setting := os.read_file(os.join_path(app.preference_dir, memory_search_seed_preference)) or { return }
	app.memory_search.seed_from_range = setting.trim_space() != 'off'
}

fn (mut app Workbench) toggle_memory_search_selection_seed() {
	mut view := &app.memory_search
	view.seed_from_range = !view.seed_from_range
	if !view.seed_from_range { view.selection_seed = none }
	if app.preference_dir == '' { return }
	setting := if view.seed_from_range { 'on\n' } else { 'off\n' }
	os.mkdir_all(app.preference_dir, mode: 0o700) or {
		view.note = 'Could not save the selection pattern preference.'
		return
	}
	write_memory_search_file(os.join_path(app.preference_dir, memory_search_seed_preference), setting) or {
		view.note = 'Could not save the selection pattern preference.'
	}
}
