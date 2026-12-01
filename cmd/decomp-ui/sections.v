module main

import ui2

const section_query_id = 'section-query'
const section_list_id = 'section-results'
const section_page_size = 100
const section_row_height = 47.0

struct SectionRow {
	index              int
	name               string
	segment            string
	kind               string
	start              string
	end                string
	size               u64
	mapped             u64
	zero_fill          u64
	file_offset        string
	file_size          u64
	available_bytes    u64
	permissions        string
	mapped_permissions string
	relro              u64
	flags              string
}

struct SectionPage {
	rows  []SectionRow
	total int
}

struct SectionDetails {
	row            SectionRow
	first_mapped   string
	last_mapped    string
	mappings       []ServiceMemoryMapping
	mappings_total int
}

struct SectionsView {
mut:
	query            string
	category         string = 'mapped'
	applied_query    string
	applied_category string
	cursor           int
	result           SectionPage
	selected         int = -1
	loaded           bool
	busy             bool
	reading          bool
	detail_index     int = -1
	details          SectionDetails
	detail_note      string
	note             string
	scroll           f64
	viewport         f64
	visible          ui2.VirtualListRange
}

fn (app &Workbench) selected_section() ?SectionRow {
	view := &app.sections
	if view.selected < 0 || view.selected >= view.result.rows.len { return none }
	return view.result.rows[view.selected]
}

fn (mut app Workbench) request_sections(cursor int) {
	if app.format == '' || app.sections.busy { return }
	app.sections.busy = true
	app.sections.note = ''
	app.requests <- ServiceRequest{
		op:       'sections_page'
		grep:     app.sections.query
		category: app.sections.category
		cursor:   cursor
		limit:    section_page_size
	}
}

fn (mut app Workbench) request_section_details() {
	view := &app.sections
	if view.busy || view.reading { return }
	row := app.selected_section() or { return }
	if row.index == view.detail_index { return }
	app.sections.reading = true
	app.requests <- ServiceRequest{ op: 'section_details', index: row.index }
}

fn (mut app Workbench) select_section(position int) {
	if position != app.sections.selected {
		app.sections.selected = position
		app.sections.detail_index = -1
		app.sections.details = SectionDetails{}
		app.sections.detail_note = ''
	}
	app.request_section_details()
}

fn (mut app Workbench) receive_sections(update Update) {
	app.sections.busy = false
	if update.err != '' {
		app.sections.note = update.err
		app.discard_result_selection(.sections)
		return
	}
	app.sections.loaded = true
	app.sections.applied_query = app.sections.query
	app.sections.applied_category = app.sections.category
	app.sections.result = update.sections
	app.sections.cursor = update.cursor
	app.sections.selected = -1
	app.sections.detail_index = -1
	app.sections.details = SectionDetails{}
	app.sections.detail_note = ''
	app.sections.scroll = 0
	ui2.scroll_to_offset(section_list_id, 0)
	app.restore_result_selection(.sections)
	if app.sections.selected < 0 && update.sections.rows.len > 0 { app.select_section(0) }
}

fn (mut app Workbench) receive_section_details(update Update) {
	app.sections.reading = false
	row := app.selected_section() or { return }
	if row.index == update.cursor {
		app.sections.detail_index = update.cursor
		app.sections.details = update.section_details
		app.sections.detail_note = update.err
	} else if app.page == .sections {
		app.request_section_details()
	}
}

fn (mut app Workbench) show_sections() {
	app.page = .sections
	if app.sections.loaded {
		app.request_section_details()
	} else {
		app.request_sections(0)
	}
}

fn (mut app Workbench) follow_section_action(event string) {
	row := app.selected_section() or { return }
	details := &app.sections.details
	if row.index != app.sections.detail_index || details.first_mapped == '' { return }
	match event {
		'section-start' { app.open_memory_at(details.first_mapped) }
		'section-end' { app.open_memory_at(details.last_mapped) }
		'section-references' {
			if !app.references.busy { app.show_incoming_references(details.first_mapped) }
		}
		'section-checksums' {
			if !app.checksums.busy && row.mapped > row.zero_fill {
				app.set_checksum_bounds(row.start, row.end)
				app.page = .checksums
			}
		}
		else {}
	}
}

fn (mut app Workbench) handle_section_event(event string) bool {
	if event == 'workspace-sections' && app.page == .memory {
		app.show_sections()
		return true
	}
	if app.page != .sections || !event.starts_with('section-') { return false }
	view := &app.sections
	if view.busy { return true }
	match event {
		section_query_id { app.sections.query = ui2.text(section_query_id) }
		'section-search' { app.request_sections(0) }
		'section-prev' {
			if view.cursor > 0 { app.request_sections(view.cursor - section_page_size) }
		}
		'section-next' {
			next := view.cursor + view.result.rows.len
			if next < view.result.total { app.request_sections(next) }
		}
		'section-start', 'section-end', 'section-references', 'section-checksums' {
			app.follow_section_action(event)
		}
		'section-retry-details' {
			app.sections.detail_index = -1
			app.sections.detail_note = ''
			app.request_section_details()
		}
		else {
			if event.starts_with('section-filter:') {
				app.sections.category = event.all_after(':')
				app.request_sections(0)
			} else if event.starts_with('section-row:') {
				index := event.all_after(':').int()
				if index >= 0 && index < view.result.rows.len { app.select_section(index) }
			} else {
				return false
			}
		}
	}
	return true
}
