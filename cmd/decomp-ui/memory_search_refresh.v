module main

import math
import ui2

enum MemoryScanMode {
	refresh
	unchanged
	changed
	increased
	decreased
}

struct MemoryMatchFormat {
	encoding   string
	width      int
	unsigned   bool
	byte_order string
}

struct MemoryRefreshMatch {
	address    string
	length     int
	encoding   string
	width      int
	unsigned   bool
	byte_order string
	refreshed  bool
}

struct MemoryRefreshValue {
	hex            string
	value          string
	previous_hex   string
	changed        bool
	comparison     int
	target_address string
}

struct MemoryReadResult {
	rows    []ServiceMemoryBytes
	skipped int
}

struct MemoryScanView {
mut:
	open    bool
	mode    MemoryScanMode = .changed
	reading bool
	note    string
	target  string
}

fn (mode MemoryScanMode) accepts(comparison int) bool {
	return match mode {
		.refresh { true }
		.unchanged { comparison == 0 }
		.changed { comparison != 0 }
		.increased { comparison > 0 }
		.decreased { comparison < 0 }
	}
}

fn (hit &ServiceMemoryBytes) refresh_spec() MemoryRefreshMatch {
	return MemoryRefreshMatch{
		address:    hit.address
		length:     hit.length
		encoding:   hit.search_format.encoding
		width:      hit.search_format.width
		unsigned:   hit.search_format.unsigned
		byte_order: hit.search_format.byte_order
		refreshed:  hit.refreshed
	}
}

fn (mut service Service) refresh_memory_results(request &ServiceRequest) !MemoryReadResult {
	service.call[[]MemoryRefreshValue](ServiceRequest{
		op:             request.op
		stage:          'begin'
		refresh_target: request.refresh_target
	})!
	comparing := request.refresh_target != ''
	mut skipped := 0
	mut rows := []ServiceMemoryBytes{cap: request.refresh_rows.len}
	for start := 0; start < request.refresh_rows.len; start += 500 {
		end := math.min(start + 500, request.refresh_rows.len)
		batch := request.refresh_rows[start..end]
		values := service.call[[]MemoryRefreshValue](ServiceRequest{
			op:              request.op
			stage:           'read'
			refresh_matches: batch.map(it.refresh_spec())
		})!
		if values.len != batch.len {
			return error('Unexpected match count in memory refresh reply.')
		}
		for i, value in values {
			if comparing && value.target_address == '' {
				skipped++
				continue
			}
			if request.scan_mode.accepts(value.comparison) {
				rows << ServiceMemoryBytes{
					...batch[i]
					hex:            value.hex
					value:          value.value
					refreshed:      true
					changed:        value.changed
					previous_hex:   if comparing || value.changed { value.previous_hex } else { '' }
					target_address: value.target_address
				}
			}
		}
	}
	service.call[[]MemoryRefreshValue](ServiceRequest{ op: request.op, stage: 'finish' })!
	return MemoryReadResult{ rows: rows, skipped: skipped }
}

fn (mut app Workbench) request_memory_read(mode MemoryScanMode, target string) {
	mut view := &app.memory_search
	if view.busy || !view.show_match_table() || !view.has_selectable_matches() { return }
	view.scan.note = ''
	view.scan.target = target
	view.table.refresh_pending = true
	view.table.refresh_mode = mode
	if app.start_memory_table_load() { return }
	app.start_memory_refresh()
}

fn (mut app Workbench) start_memory_refresh() {
	mut view := &app.memory_search
	rows := view.matches_with_directions(view.all_bulk_matches())
	mode := view.table.refresh_mode
	view.table.refresh_pending = false
	if rows.len == 0 {
		view.scan.note = 'No matches to reread.'
		view.scan.target = ''
		return
	}
	view.busy = true
	view.scan.reading = true
	app.requests <- ServiceRequest{
		op:             'refresh_memory'
		refresh_rows:   rows
		refresh_target: view.scan.target
		scan_mode:      mode
	}
}

fn (mut app Workbench) receive_memory_refresh(update Update) {
	mut view := &app.memory_search
	if !view.scan.reading { return }
	view.busy = false
	view.scan.reading = false
	view.scan.target = ''
	if update.err != '' {
		view.scan.note = update.err
		app.status = update.err
		return
	}
	if update.memory_comparison.target != '' {
		view.comparison = update.memory_comparison
		ui2.scroll_to_offset(memory_compare_list_id, 0)
		return
	}
	rows := update.memory_search.matches
	view.result = ServiceMemorySearch{}
	view.resume = ''
	view.previous.clear()
	view.bulk_request = none
	view.combined = false
	view.combined_rows = []
	view.find_matches.clear()
	view.find_order.clear()
	view.find_highlight = ''
	view.removed_matches.clear()
	view.highlighted_bulk.clear()
	view.highlights_dirty = true
	view.table.bulk = rows
	view.table.complete = true
	view.note = ''
	view.show_all_memory_matches()
	changed := rows.filter(it.changed).len
	view.scan.note = '${rows.len} ${if rows.len == 1 { 'match' } else { 'matches' }} · ${changed} changed'
	ui2.scroll_to_offset(memory_search_list_id, 0)
}

fn (mut app Workbench) handle_memory_refresh(event string) bool {
	mut view := &app.memory_search
	match event {
		'memory-search-scan-panel' { view.scan.open = !view.scan.open }
		'memory-search-refresh' { app.request_memory_read(.refresh, '') }
		'memory-search-scan' { app.request_memory_read(view.scan.mode, '') }
		'memory-search-compare' { app.choose_memory_compare_target() }
		'memory-search-scan-unchanged' { view.scan.mode = .unchanged }
		'memory-search-scan-changed' { view.scan.mode = .changed }
		'memory-search-scan-increased' { view.scan.mode = .increased }
		'memory-search-scan-decreased' { view.scan.mode = .decreased }
		else { return false }
	}
	return true
}
