module main

import encoding.hex
import math
import strconv
import ui2

const memory_page_size = 256
const memory_address_id = 'memory-address'

struct ServiceMemoryMapping {
	start       string
	end         string
	permissions string
	file_offset u64
	file_size   u64
	zero_fill   u64
	relro       bool
}

struct ServiceMemoryMap {
	mappings    []ServiceMemoryMapping
	file_ranges []ServiceMemoryMapping
}

struct ServiceMemoryBytes {
	address        string
	length         int
	hex            string
	value          string
	context        ServiceMemoryMatchContext
	search_format  MemoryMatchFormat @[skip]
	refreshed      bool              @[skip]
	changed        bool              @[skip]
	previous_hex   string            @[skip]
	target_address string            @[skip]
}

struct ServiceMemoryMatchContext {
	label        string
	unit         string
	unit_address string
}

struct MemoryRange {
	start       u64
	end         u64
	permissions string
	file_offset u64
	file_size   u64
	relro       bool
}

struct MemoryPage {
	start  u64
	length int
}

struct MemorySelection {
	start u64
	file  bool @[omitempty]
mut:
	end u64
}

struct MemoryView {
mut:
	ranges           []MemoryRange
	alternate_ranges []MemoryRange
	file             bool
	map_loading      bool
	map_ready        bool
	region           int = -1
	query            string
	note             string
	page             MemoryPage
	selection        u64
	selection_anchor ?u64
	match_selection  []MemorySelection
	bytes            []u8
	reading          bool
	wanted           ?u64
	wanted_file      bool
	reveal           bool
	scroll           f64
	viewport         f64
	visible          ui2.VirtualListRange
}

fn (memory &MemoryView) selected_range() ?MemorySelection {
	anchor := memory.selection_anchor?
	if memory.region < 0 || memory.region >= memory.ranges.len || memory.wanted != none {
		return none
	}
	region := &memory.ranges[memory.region]
	if anchor < region.start || anchor >= region.end || memory.selection < region.start
		|| memory.selection >= region.end {
		return none
	}
	return MemorySelection{
		start: math.min(anchor, memory.selection)
		end:   math.max(anchor, memory.selection) + 1
		file:  memory.file
	}
}

fn (memory &MemoryView) selected_ranges() []MemorySelection {
	if memory.match_selection.len > 0 { return memory.match_selection }
	if range := memory.selected_range() { return [range] }
	return []
}

fn parse_memory_address(value string) ?u64 {
	text := value.trim_space()
	if text == '' || text.starts_with('-') {
		return none
	}
	return strconv.parse_uint(text, 0, 64) or { return none }
}

struct MemoryLocation {
	address u64
	file    bool
}

fn memory_location(address u64, file bool) string {
	return if file { 'file:0x${address:x}' } else { '0x${address:x}' }
}

fn parse_memory_location(value string) ?MemoryLocation {
	text := value.trim_space()
	file := text.starts_with('file:')
	address := parse_memory_address(if file { text[5..] } else { text })?
	return MemoryLocation{ address: address, file: file }
}

fn (mapping ServiceMemoryMapping) memory_range() !MemoryRange {
	start := parse_memory_address(mapping.start) or { return error('Invalid mapping start') }
	end := parse_memory_address(mapping.end) or { return error('Invalid mapping end') }
	if end < start || mapping.file_size > end - start
		|| mapping.zero_fill != end - start - mapping.file_size {
		return error('Invalid mapping extent at ${mapping.start}')
	}
	return MemoryRange{
		start:       start
		end:         end
		permissions: mapping.permissions
		file_offset: mapping.file_offset
		file_size:   mapping.file_size
		relro:       mapping.relro
	}
}

fn (region MemoryRange) page_at(address u64) MemoryPage {
	page := (address - region.start) / memory_page_size
	start := region.start + page * memory_page_size
	remaining := region.end - start
	return MemoryPage{
		start:  start
		length: int(if remaining < memory_page_size {
			remaining
		} else {
			memory_page_size
		})
	}
}

fn (memory &MemoryView) range_at(address u64) int {
	for index, region in memory.ranges {
		if address >= region.start && address < region.end {
			return index
		}
	}
	return -1
}

fn (memory &MemoryView) page_neighbor(forward bool) ?u64 {
	if memory.region < 0 {
		return none
	}
	region := memory.ranges[memory.region]
	if forward {
		next := memory.page.start + u64(memory.page.length)
		if next < region.end {
			return next
		}
		if memory.region + 1 < memory.ranges.len {
			return memory.ranges[memory.region + 1].start
		}
	} else {
		if memory.page.start > region.start {
			return memory.page.start - memory_page_size
		}
		if memory.region > 0 {
			return memory.ranges[memory.region - 1].end - 1
		}
	}
	return none
}

fn (mut app Workbench) request_memory_map() {
	if app.format == '' || app.memory.map_loading || app.memory.map_ready {
		return
	}
	app.memory.map_loading = true
	app.memory.note = 'Loading mapped ranges…'
	app.requests <- ServiceRequest{ op: 'memory_map' }
}

fn (mut app Workbench) receive_memory_map(update Update) {
	app.memory.map_loading = false
	if update.err != '' {
		app.memory.note = update.err
		return
	}
	mut ranges := []MemoryRange{cap: update.memory_map.mappings.len}
	for mapping in update.memory_map.mappings {
		region := mapping.memory_range() or {
			app.memory.note = err.msg()
			return
		}
		if region.end > region.start {
			ranges << region
		}
	}
	app.memory.ranges = ranges
	app.memory.alternate_ranges = []
	for mapping in update.memory_map.file_ranges {
		region := mapping.memory_range() or {
			app.memory.note = err.msg()
			return
		}
		if region.end > region.start { app.memory.alternate_ranges << region }
	}
	app.memory.map_ready = true
	app.memory.note = ''
	if address := app.memory.wanted {
		app.memory.wanted = none
		app.inspect_memory_space(address, app.memory.wanted_file)
	} else if ranges.len > 0 {
		selected := parse_memory_address(app.selected_function_address()) or { ranges[0].start }
		app.inspect_memory(if app.memory.range_at(selected) >= 0 {
			selected
		} else {
			ranges[0].start
		})
	} else {
		app.memory.note = 'This image has no mapped ranges.'
	}
}

fn (mut app Workbench) open_memory_at(address string) {
	target := parse_memory_location(address) or { return }
	app.page = .memory
	app.memory.selection_anchor = none
	app.memory.match_selection = []
	app.inspect_memory_space(target.address, target.file)
}

fn (mut app Workbench) inspect_memory(address u64) {
	app.inspect_memory_space(address, app.memory.file)
}

fn (mut app Workbench) inspect_memory_space(address u64, file bool) {
	if !app.memory.map_ready || app.memory.reading {
		app.memory.wanted = address
		app.memory.wanted_file = file
		app.request_memory_map()
		return
	}
	if file != app.memory.file {
		if !app.memory.alternate_ranges.any(address >= it.start && address < it.end) {
			app.memory.note = 'No range contains ${memory_location(address, file)}.'
			return
		}
		ranges := app.memory.ranges
		app.memory.ranges = app.memory.alternate_ranges
		app.memory.alternate_ranges = ranges
		app.memory.region = -1
		app.memory.file = file
		app.memory.scroll = 0
	}
	app.memory.query = memory_location(address, file)
	index := app.memory.range_at(address)
	if index < 0 {
		app.memory.note = 'Address 0x${address:x} is unmapped.'
		return
	}
	region := &app.memory.ranges[index]
	if anchor := app.memory.selection_anchor {
		if anchor < region.start || anchor >= region.end {
			app.memory.selection_anchor = none
		}
	}
	page := region.page_at(address)
	cached := index == app.memory.region && page == app.memory.page
		&& app.memory.bytes.len == page.length
	app.memory.region = index
	app.memory.selection = address
	app.memory.reveal = true
	if cached {
		app.memory.note = ''
		return
	}
	app.memory.page = page
	app.memory.bytes = []
	app.memory.reading = true
	app.memory.note = 'Reading mapped bytes…'
	app.requests <- ServiceRequest{ op: 'bytes', address: memory_location(page.start, file), length: page.length }
}

fn decode_memory_space_page(response ServiceMemoryBytes, page MemoryPage, file bool) ![]u8 {
	address := parse_memory_location(response.address) or { return error('Invalid byte reply address') }
	if address.address != page.start || address.file != file || response.length != page.length
		|| response.hex.len != page.length * 2 {
		return error('Byte reply does not match the requested range')
	}
	return hex.decode(response.hex)
}

fn (mut app Workbench) receive_memory_bytes(update Update) {
	app.memory.reading = false
	app.memory.note = update.err
	if update.err == '' {
		bytes := decode_memory_space_page(update.memory_bytes, app.memory.page, app.memory.file) or {
			app.memory.note = err.msg()
			[]u8{}
		}
		app.memory.bytes = bytes
	}
	if wanted := app.memory.wanted {
		app.memory.wanted = none
		app.inspect_memory_space(wanted, app.memory.wanted_file)
	}
}

fn (app &Workbench) memory_data_address() string {
	memory := &app.memory
	if memory.file { return '' }
	if memory.bytes.len > 0 && memory.region >= 0 && memory.region < memory.ranges.len
		&& !memory.ranges[memory.region].permissions.contains('x') {
		address := '0x${memory.selection:x}'
		if app.function_index(address) < 0 { return address }
	}
	return ''
}

fn (mut app Workbench) handle_memory_event(event string) bool {
	match event {
		'workspace-memory' {
			app.page = .memory
			app.request_memory_map()
		}
		'memory-retry-map' { app.request_memory_map() }
		'memory-highlight-matches' {
			if app.page == .memory {
				app.memory_search.show_highlights = !app.memory_search.show_highlights
			}
		}
		'memory-switch-space' {
			if !app.memory.reading && app.memory.alternate_ranges.len > 0 {
				app.memory.selection_anchor = none
				app.inspect_memory_space(app.memory.alternate_ranges[0].start, !app.memory.file)
			}
		}
		'memory-select-range' {
			if app.page == .memory && app.memory.bytes.len > 0 && !app.memory.reading {
				app.memory.selection_anchor = if app.memory.selection_anchor == none
					&& app.memory.match_selection.len == 0 {
					?u64(app.memory.selection)
				} else {
					none
				}
				app.memory.match_selection = []
			}
		}
		'memory-search-selection' {
			if app.page == .memory && !app.memory.reading && !app.memory_search.busy {
				selection := app.memory.selected_ranges()
				if selection.len > 0 {
					app.open_memory_search()
					app.memory_search.hide_search = false
					app.memory_search.use_selection(selection)
				}
			}
		}
		memory_address_id {
			if !app.memory.reading {
				app.memory.query = ui2.text(memory_address_id)
			}
		}
		'memory-go' {
			if !app.memory.reading && app.memory.map_ready {
				if target := parse_memory_location(app.memory.query) {
					if target.file != app.memory.file { app.memory.selection_anchor = none }
					app.inspect_memory_space(target.address, target.file)
				} else {
					app.memory.note = 'Enter a virtual address or a file: offset.'
				}
			}
		}
		'memory-prev', 'memory-next' {
			if !app.memory.reading {
				if address := app.memory.page_neighbor(event == 'memory-next') {
					app.inspect_memory(address)
				}
			}
		}
		'memory-references' {
			if !app.memory.file && app.memory.bytes.len > 0 && !app.references.busy {
				app.show_incoming_references('0x${app.memory.selection:x}')
			}
		}
		'memory-code' {
			if !app.memory.file && app.memory.bytes.len > 0 {
				address := '0x${app.memory.selection:x}'
				app.open_reference_location(app.function_index(address), address)
			}
		}
		'memory-annotate-data' { app.show_data_annotations(app.memory_data_address()) }
		else {
			if event.starts_with('memory-region:') {
				index := event.all_after(':').int()
				if !app.memory.reading && index >= 0 && index < app.memory.ranges.len {
					app.inspect_memory(app.memory.ranges[index].start)
				}
			} else if event.starts_with('memory-byte:') {
				index := event.all_after(':').int()
				if index >= 0 && index < app.memory.bytes.len {
					app.memory.selection = app.memory.page.start + u64(index)
					app.memory.query = memory_location(app.memory.selection, app.memory.file)
					app.memory.note = ''
				}
			} else {
				return false
			}
		}
	}
	return true
}
