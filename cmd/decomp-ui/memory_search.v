module main

import strconv
import ui2

const memory_search_pattern_id = 'memory-search-pattern'
const memory_search_start_id = 'memory-search-start'
const memory_search_end_id = 'memory-search-end'
const memory_search_alignment_id = 'memory-search-alignment'
const memory_search_find_from_id = 'memory-search-find-from'
const memory_search_list_id = 'memory-search-results'
const memory_search_panel_scroll_id = 'memory-search-panel-scroll'
const memory_search_preview_id = 'memory-search-pattern-preview'
const memory_search_page_size = 100
const memory_search_recent_limit = 8

enum MemorySearchEncoding {
	hex
	binary
	ascii
	utf8
	utf16le
	utf16be
	decimal
	float
	double
	regex
}

fn (encoding MemorySearchEncoding) numeric() bool {
	return encoding in [.decimal, .float, .double]
}

fn (encoding MemorySearchEncoding) text() bool {
	return encoding in [.ascii, .utf8, .utf16le, .utf16be]
}

enum MemorySearchMove {
	first
	previous
	next
	find_previous
	find_next
}

fn (move MemorySearchMove) directional() bool {
	return move in [.find_previous, .find_next]
}

fn (move MemorySearchMove) scope() string {
	return match move {
		.find_previous { 'backward' }
		.find_next { 'forward' }
		else { '' }
	}
}

fn (move MemorySearchMove) miss_message(address string) string {
	direction := if move == .find_previous { 'before' } else { 'after' }
	return 'No matching bytes ${direction} ${address}.'
}

struct ServiceMemorySearch {
	matches       []ServiceMemoryBytes
	next          string
	limit_reached bool
}

struct ServiceMemoryPattern {
	bytes string
	mask  string
}

struct MemorySearchQuery {
mut:
	pattern          string
	encoding         MemorySearchEncoding
	text_encoding    MemorySearchEncoding = .utf8
	ignore_case      bool
	escape_sequences bool
	start            string
	end              string
	alignment        string
	width            int = 32
	unsigned         bool
	byte_order       string = 'little'
	hex_byte_order   string = 'big'
	instructions     bool   = true
	defined_data     bool   = true
	undefined_data   bool   = true
	loaded_blocks    bool   = true
	file_bytes       bool
	selection_scope  []MemorySelection
	manual_regions   ?MemorySearchRegions
}

struct MemorySearchView {
	MemorySearchQuery
mut:
	resume            string
	previous          []string
	result            ServiceMemorySearch
	bulk_request      ?ServiceRequest
	match_limit       string
	limit_reached     bool
	combined          bool
	combined_rows     []ServiceMemoryBytes
	combine_menu      bool
	merge             MemorySearchMerge
	move              MemorySearchMove
	busy              bool
	note              string
	preview           ServiceMemoryPattern
	preview_error     string
	preview_revision  int
	preview_requested int
	preview_busy      bool
	recent            []MemorySearchQuery
	show_recent       bool
	hide_search       bool
	hide_options      bool
	auto_selection    bool = true
	seed_from_range   bool = true
	memory_selection  []MemorySelection
	selection_seed    ?MemorySearchSeed
	find_from         string
	find_matches      map[string]ServiceMemoryBytes
	find_order        []string
	find_highlight    string
	repeat_origin     ?NavigationPoint
	selected_matches  map[string]bool
	removed_matches   map[string]bool
	table             MemorySearchTable
	scan              MemoryScanView
	comparison        MemoryComparisonView
	filter_options    MemoryResultFilterOptions
	show_filter_menu  bool
	column_filter     MemoryColumnFilterView
	columns           MemorySearchColumnPreferences
	show_columns      bool
	navigation        MemorySearchNavigation
	show_highlights   bool = true
	highlighted_bulk  map[string]MemorySelection
	highlight_ranges  []MemorySelection
	highlights_dirty  bool
	listing_highlight CodeDocument
}

fn (mut view MemorySearchView) clear_results() {
	view.result = ServiceMemorySearch{}
	view.bulk_request = none
	view.limit_reached = false
	view.combined = false
	view.combined_rows = []
	view.combine_menu = false
	view.previous.clear()
	view.resume = ''
	view.note = ''
	view.show_recent = false
	view.find_matches.clear()
	view.find_order.clear()
	view.find_highlight = ''
	view.selected_matches.clear()
	view.navigation.clear_focus()
	view.removed_matches.clear()
	view.table = MemorySearchTable{}
	view.scan.note = ''
	view.comparison = MemoryComparisonView{}
	view.column_filter.draft = []
	view.column_filter.error = ''
	view.column_filter.presets.name = ''
	view.column_filter.presets.note = ''
	view.highlighted_bulk.clear()
	view.highlight_ranges.clear()
	view.highlights_dirty = false
	view.listing_highlight = CodeDocument{}
}

fn (mut view MemorySearchView) query_edited() {
	view.show_recent = false
	view.note = ''
	view.scan.note = ''
	view.clear_find_highlight()
}

fn (mut view MemorySearchView) set_find_origin(address string) {
	if view.find_from == address { return }
	view.find_from = address
	view.note = ''
	view.clear_find_highlight()
}

fn (mut view MemorySearchView) clear_find_highlight() {
	if view.find_highlight == '' { return }
	view.find_highlight = ''
	view.refresh_match_table()
}

fn (mut view MemorySearchView) clear_preview() {
	view.preview_revision++
	view.preview = ServiceMemoryPattern{}
	view.preview_error = ''
}

fn (query &MemorySearchQuery) pattern_request() ServiceRequest {
	return ServiceRequest{
		pattern:          query.pattern
		encoding:         query.encoding.str()
		width:            if query.encoding == .decimal { query.width } else { 0 }
		unsigned:         query.encoding == .decimal && query.unsigned
		byte_order:       query.selected_byte_order()
		ignore_case:      query.encoding.text() && query.ignore_case
		escape_sequences: query.encoding.text() && query.escape_sequences
	}
}

fn (query &MemorySearchQuery) selected_byte_order() string {
	if query.encoding == .hex { return query.hex_byte_order }
	if query.encoding.numeric() { return query.byte_order }
	return ''
}

fn (query &MemorySearchQuery) has_code_types() bool {
	return query.instructions || query.defined_data || query.undefined_data
}

fn (query &MemorySearchQuery) selected_code_types() []string {
	if query.instructions && query.defined_data && query.undefined_data { return []string{} }
	mut types := []string{}
	if query.instructions { types << 'instruction' }
	if query.defined_data { types << 'defined' }
	if query.undefined_data { types << 'undefined' }
	return types
}

fn (query &MemorySearchQuery) search_bounds() (string, string) {
	if query.selection_scope.len == 1 {
		selection := query.selection_scope[0]
		return memory_location(selection.start, selection.file), memory_location(selection.end, selection.file)
	}
	if query.selection_scope.len > 1 { return '', '' }
	return query.start, query.end
}

fn (query &MemorySearchQuery) has_search_scope() bool {
	return (query.loaded_blocks || query.file_bytes) && query.has_code_types()
}

fn (query &MemorySearchQuery) search_regions() []string {
	if !query.file_bytes { return []string{} }
	return if query.loaded_blocks { ['loaded', 'file'] } else { ['file'] }
}

fn (query &MemorySearchQuery) navigation_origin(address string) string {
	if query.file_bytes && !query.loaded_blocks && !address.contains(':') {
		return 'va:${address}'
	}
	return address
}

fn (query &MemorySearchQuery) search_request() ServiceRequest {
	alignment := query.alignment.trim_space()
	start, end := query.search_bounds()
	return ServiceRequest{
		...query.pattern_request()
		address:          start.trim_space()
		end:              end.trim_space()
		alignment:        if alignment == '' { 1 } else { alignment.int() }
		code_types:       query.selected_code_types()
		regions:          query.search_regions()
		selection_ranges: if query.selection_scope.len > 1 {
			query.selection_scope
		} else {
			[]MemorySelection{}
		}
	}
}

fn (mut view MemorySearchView) remember_search() {
	entry := view.MemorySearchQuery
	key := entry.search_request()
	mut recent := [entry]
	for older in view.recent {
		if recent.len == memory_search_recent_limit { break }
		if older.search_request() != key { recent << older }
	}
	view.recent = recent
}

fn (mut view MemorySearchView) recall_search(index int) bool {
	if !view.show_recent || index < 0 || index >= view.recent.len { return false }
	view.MemorySearchQuery = view.recent[index]
	view.hide_search = false
	view.query_edited()
	view.clear_preview()
	return true
}

fn (mut app Workbench) request_memory_pattern_preview() {
	view := &app.memory_search
	if app.format == '' || view.pattern == '' || view.busy || view.preview_busy
		|| view.preview_revision == view.preview_requested {
		return
	}
	request := ServiceRequest{
		...view.pattern_request()
		op:     'preview_memory_pattern'
		cursor: view.preview_revision
	}
	// Keep at most one preview in the service queue and send the latest edit when it returns.
	if app.requests.try_push(request) == .success {
		app.memory_search.preview_requested = request.cursor
		app.memory_search.preview_busy = true
	}
}

fn (mut view MemorySearchView) receive_pattern_preview(update Update) {
	view.preview_busy = false
	if update.cursor != view.preview_revision { return }
	view.preview = update.memory_pattern
	view.preview_error = update.err
}

fn (query &MemorySearchQuery) validated_memory_request() !ServiceRequest {
	text := query.alignment.trim_space()
	if text != '' {
		value := strconv.parse_uint(text, 10, 31) or {
			return error('Enter a positive decimal byte alignment.')
		}
		if value == 0 { return error('Enter a positive decimal byte alignment.') }
	}
	return ServiceRequest{
		...query.search_request()
		op:              'search_memory'
		limit:           memory_search_page_size
		include_context: true
	}
}

fn (mut app Workbench) request_memory_search(move MemorySearchMove) {
	if app.format == '' || app.memory_search.busy { return }
	view := &app.memory_search
	origin := view.find_from.trim_space()
	paging := move in [.previous, .next]
	if paging && view.table.active() { return }
	if !paging && (view.pattern == '' || !view.has_search_scope()) { return }
	if move.directional() && origin == '' { return }
	resume := match move {
		.first, .find_previous, .find_next { '' }
		.previous {
			if app.memory_search.previous.len == 0 { return }
			app.memory_search.previous.last()
		}
		.next {
			if app.memory_search.result.next == '' { return }
			app.memory_search.result.next
		}
	}
	if paging && view.combined {
		app.memory_search.busy = true
		app.memory_search.move = move
		app.receive_memory_search(Update{ memory_search: view.combined_page(resume) })
		return
	}
	saved := if paging { view.bulk_request } else { none }
	request := saved or {
		view.memory_result_request(!move.directional()) or {
			app.memory_search.note = err.msg()
			return
		}
	}
	mut page_index := 0
	if paging {
		page_index = view.previous.len + if move == .next { 1 } else { -1 }
	}
	app.memory_search.show_recent = false
	app.memory_search.combine_menu = false
	app.memory_search.busy = true
	app.memory_search.move = move
	page := request.memory_page_request(resume, memory_search_page_size, page_index * memory_search_page_size)
	app.requests <- ServiceRequest{
		...page
		op:     if move.directional() { 'find_memory' } else { 'search_memory' }
		origin: if move.directional() { origin } else { '' }
		scope:  move.scope()
	}
}

fn (mut app Workbench) receive_memory_search(update Update) {
	if !app.memory_search.busy { return }
	if app.memory_search.table.loading {
		app.receive_memory_table_page(update)
		return
	}
	if app.memory_search.merge.operation != .replace {
		app.receive_memory_merge(update)
		return
	}
	app.memory_search.busy = false
	if origin := app.memory_search.repeat_origin {
		app.memory_search.repeat_origin = none
		app.receive_memory_repeat(&origin, update)
		return
	}
	app.memory_search.note = update.err
	app.memory_search.scan.note = ''
	if update.err != '' { return }
	match app.memory_search.move {
		.first {
			app.memory_search.remember_search()
			app.memory_search.clear_results()
			if request := app.memory_search.memory_result_request(true) {
				app.memory_search.bulk_request = request
			}
		}
		.previous {
			app.memory_search.resume = app.memory_search.previous.pop()
			app.memory_search.selected_matches.clear()
			app.memory_search.navigation.clear_focus()
		}
		.next {
			app.memory_search.previous << app.memory_search.resume
			app.memory_search.resume = app.memory_search.result.next
			app.memory_search.selected_matches.clear()
			app.memory_search.navigation.clear_focus()
		}
		.find_previous, .find_next {
			app.memory_search.remember_search()
			if update.memory_search.matches.len == 0 {
				app.memory_search.note = app.memory_search.move.miss_message(app.memory_search.find_from.trim_space())
			} else {
				app.memory_search.add_find_match(update.memory_search.matches[0])
				ui2.scroll_to_offset(memory_search_list_id, 0)
			}
			return
		}
	}
	app.memory_search.result = update.memory_search
	if !app.memory_search.combined {
		if saved := app.memory_search.bulk_request {
			count := app.memory_search.previous.len * memory_search_page_size + update.memory_search.matches.len
			if saved.memory_limit_reached(count, &update.memory_search) {
				app.memory_search.limit_reached = true
				app.memory_search.result = ServiceMemorySearch{ ...update.memory_search, next: '' }
			}
		}
		app.memory_search.record_highlight_page(update.memory_search.matches)
	}
	if app.memory_search.result.matches.len == 0 {
		app.memory_search.note = 'No matching bytes in this range.'
	}
	ui2.scroll_to_offset(memory_search_list_id, 0)
}

fn (mut app Workbench) open_memory_search() {
	if app.page != .memory_search && !app.memory_search.busy {
		app.memory_search.selection_seed = none
		if app.page == .memory {
			app.sync_memory_search_selection()
			app.memory_search.prepare_selection_seed(app.memory.selected_ranges())
		}
		origin := app.go_to_origin()
		address := go_to_start(&origin)
		if address != '' {
			app.memory_search.set_find_origin(app.memory_search.navigation_origin(address))
		}
	}
	app.page = .memory_search
}

fn (mut app Workbench) handle_memory_search_event(event string) bool {
	if event == 'workspace-memory-search' {
		app.open_memory_search()
		return true
	}
	if app.page != .memory_search || !event.starts_with('memory-search-') { return false }
	if app.memory_search.comparison.target != '' {
		return app.handle_memory_comparison_event(event)
	}
	if event == 'memory-search-toggle-search' {
		app.memory_search.hide_search = !app.memory_search.hide_search
		return true
	}
	if event == 'memory-search-toggle-options' {
		app.memory_search.hide_options = !app.memory_search.hide_options
		return true
	}
	if event == 'memory-search-highlight-matches' {
		app.memory_search.show_highlights = !app.memory_search.show_highlights
		return true
	}
	if event == 'memory-search-combine-cancel' {
		app.memory_search.merge.cancelled = true
		return true
	}
	if event == memory_search_filter_id || event == 'memory-search-clear-filter' {
		if !app.memory_search.show_recent && app.memory_search.table.export_path == ''
			&& !app.memory_search.table.select_pending
			&& !app.memory_search.table.refresh_pending
			&& (!app.memory_search.busy || app.memory_search.table.loading) {
			app.edit_memory_match_filter(if event == memory_search_filter_id {
				ui2.text(event)
			} else {
				''
			})
		}
		return true
	}
	if event == 'memory-search-cancel-table-load' {
		if app.memory_search.table.loading {
			app.memory_search.table.text = ''
			app.memory_search.table.column = .search_order
			app.memory_search.table.descending = false
			app.memory_search.table.export_path = ''
			app.memory_search.table.select_pending = false
			app.memory_search.table.refresh_pending = false
			app.memory_search.scan.target = ''
			app.memory_search.table.rules = []
		}
		return true
	}
	if app.memory_search.busy { return true }
	if event == memory_search_match_limit_id {
		app.edit_memory_match_limit(ui2.text(event))
		return true
	}
	if app.handle_memory_column_filter(event) { return true }
	if app.handle_memory_result_filter_options(event) { return true }
	if app.handle_memory_result_export(event) { return true }
	if app.handle_memory_refresh(event) { return true }
	if event.starts_with(memory_search_sort_prefix) {
		if app.memory_search.show_match_table() {
			column := MemorySearchColumn.from(event.all_after(memory_search_sort_prefix)) or { return true }
			app.sort_memory_matches(column)
		}
		return true
	}
	if app.handle_memory_columns(event) || app.handle_memory_combine(event) { return true }
	if app.memory_search.handle_match_selection(event) { return true }
	if app.handle_memory_search_navigation(event) { return true }
	match event {
		memory_search_pattern_id, memory_search_start_id, memory_search_end_id,
		memory_search_alignment_id,
		'memory-search-hex', 'memory-search-binary', 'memory-search-text',
		'memory-search-ascii', 'memory-search-utf8', 'memory-search-utf16le',
		'memory-search-utf16be',
		'memory-search-ignore-case', 'memory-search-escape-sequences',
		'memory-search-decimal', 'memory-search-float', 'memory-search-double',
		'memory-search-regex',
		'memory-search-little', 'memory-search-big', 'memory-search-unsigned' {
			match event {
				memory_search_pattern_id { app.memory_search.pattern = ui2.text(event) }
				memory_search_start_id { app.memory_search.start = ui2.text(event) }
				memory_search_end_id { app.memory_search.end = ui2.text(event) }
				memory_search_alignment_id { app.memory_search.alignment = ui2.text(event) }
				'memory-search-hex' { app.memory_search.encoding = .hex }
				'memory-search-binary' { app.memory_search.encoding = .binary }
				'memory-search-text' {
					app.memory_search.encoding = app.memory_search.text_encoding
				}
				'memory-search-ascii' { app.memory_search.encoding = .ascii }
				'memory-search-utf8' { app.memory_search.encoding = .utf8 }
				'memory-search-utf16le' { app.memory_search.encoding = .utf16le }
				'memory-search-utf16be' { app.memory_search.encoding = .utf16be }
				'memory-search-ignore-case' {
					app.memory_search.ignore_case = !app.memory_search.ignore_case
				}
				'memory-search-escape-sequences' {
					app.memory_search.escape_sequences = !app.memory_search.escape_sequences
				}
				'memory-search-decimal' { app.memory_search.encoding = .decimal }
				'memory-search-float' { app.memory_search.encoding = .float }
				'memory-search-double' { app.memory_search.encoding = .double }
				'memory-search-regex' { app.memory_search.encoding = .regex }
				'memory-search-little', 'memory-search-big' {
					order := event.all_after_last('-')
					if app.memory_search.encoding == .hex {
						app.memory_search.hex_byte_order = order
					} else {
						app.memory_search.byte_order = order
					}
				}
				'memory-search-unsigned' {
					app.memory_search.unsigned = !app.memory_search.unsigned
				}
				else {}
			}
			if app.memory_search.encoding.text() {
				app.memory_search.text_encoding = app.memory_search.encoding
			}
			app.memory_search.query_edited()
			if event !in [memory_search_start_id, memory_search_end_id, memory_search_alignment_id] {
				app.memory_search.clear_preview()
			}
		}
		'memory-search-run' { app.request_memory_search(.first) }
		'memory-search-prev' { app.request_memory_search(.previous) }
		'memory-search-next' { app.request_memory_search(.next) }
		memory_search_find_from_id { app.memory_search.set_find_origin(ui2.text(event)) }
		'memory-search-find-previous' { app.request_memory_search(.find_previous) }
		'memory-search-find-next' { app.request_memory_search(.find_next) }
		'memory-search-make-selection' { app.select_memory_matches() }
		'memory-search-check-all-matches' { app.select_all_memory_matches() }
		'memory-search-selection-only' {
			selection := app.memory.selected_ranges()
			app.memory_search.memory_selection = selection
			if app.memory_search.selection_scope.len > 0 {
				app.memory_search.use_selection([])
			} else if selection.len > 0 {
				app.memory_search.use_selection(selection)
			}
		}
		'memory-search-auto-selection' { app.toggle_memory_search_auto_selection() }
		'memory-search-fill-from-selection' { app.toggle_memory_search_selection_seed() }
		'memory-search-instructions', 'memory-search-defined', 'memory-search-undefined' {
			match event {
				'memory-search-instructions' {
					app.memory_search.instructions = !app.memory_search.instructions
				}
				'memory-search-defined' {
					app.memory_search.defined_data = !app.memory_search.defined_data
				}
				else { app.memory_search.undefined_data = !app.memory_search.undefined_data }
			}
			app.memory_search.query_edited()
		}
		'memory-search-loaded-blocks', 'memory-search-file-bytes' {
			if event == 'memory-search-loaded-blocks' {
				app.memory_search.loaded_blocks = !app.memory_search.loaded_blocks
			} else {
				app.memory_search.file_bytes = !app.memory_search.file_bytes
			}
			if app.memory_search.find_from.trim_space() != '' {
				app.memory_search.set_find_origin(app.memory_search.navigation_origin(app.memory_search.find_from))
			}
			app.memory_search.query_edited()
		}
		'memory-search-recent' {
			if app.memory_search.recent.len > 0 {
				app.memory_search.show_recent = !app.memory_search.show_recent
			}
		}
		else {
			if event.starts_with('memory-search-recent:') {
				index := strconv.atoi(event.all_after(':')) or { return true }
				if app.memory_search.recall_search(index) {
					ui2.after(0.015, fn () { ui2.focus(memory_search_pattern_id) })
				}
				return true
			}
			if event.starts_with('memory-search-width:') {
				app.memory_search.width = event.all_after(':').int()
				app.memory_search.query_edited()
				app.memory_search.clear_preview()
				return true
			}
			return false
		}
	}
	return true
}
