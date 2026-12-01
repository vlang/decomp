module main

import ui2

const reference_page_size = 200
const reference_address_id = 'reference-address'

struct ReferenceSite {
	address          string
	target_address   string
	slot_address     string
	function_address string
	kind             string
	width            int
	symbol           string
	library          string
	case_index       ?int
}

struct ServiceReferences {
	references []ReferenceSite
	total      int
}

enum ReferenceDirection {
	to
	from
	function
}

struct ReferencesView {
mut:
	direction         ReferenceDirection
	address           string
	applied_address   string
	applied_direction ReferenceDirection
	applied_cursor    int
	loaded            bool
	rows              []ReferenceSite
	total             int
	cursor            int
	selected          int = -1
	busy              bool
	note              string
	scroll            f64
	viewport          f64
	visible           ui2.VirtualListRange
}

fn (mut app Workbench) show_references() {
	app.page = .references
	if app.references.address == '' && app.selected >= 0 {
		app.references.address = app.functions[app.selected].address
		app.request_reference_sites(0)
	}
}

fn (mut app Workbench) references_for_selection() {
	if app.selected < 0 {
		return
	}
	address := if app.listing_site != '' {
		app.listing_site
	} else {
		app.functions[app.selected].address
	}
	app.show_incoming_references(address)
}

fn (mut app Workbench) show_incoming_references(address string) {
	if app.references.busy {
		return
	}
	app.page = .references
	app.references.direction = .to
	app.references.address = address
	app.clear_reference_page()
	app.request_reference_sites(0)
}

fn (mut app Workbench) clear_reference_page() {
	app.references.loaded = false
	app.references.rows = []
	app.references.cursor = 0
	app.references.total = 0
	app.references.selected = -1
	app.references.scroll = 0
	app.references.note = ''
	ui2.scroll_to_offset(reference_list_id, 0)
}

fn (mut app Workbench) request_reference_sites(cursor int) {
	if app.format == '' || app.references.busy {
		return
	}
	address := normalized_bookmark_address(app.references.address.trim_space())
	if address == '' {
		app.references.note = 'Enter an image address, such as 0x401000.'
		return
	}
	app.references.address = address
	app.references.applied_address = address
	app.references.applied_direction = app.references.direction
	app.references.applied_cursor = cursor
	app.references.loaded = false
	app.references.busy = true
	app.references.note = 'Finding references…'
	app.requests <- ServiceRequest{
		op:      'references'
		scope:   app.references.direction.str()
		address: address
		cursor:  cursor
		limit:   reference_page_size
	}
}

fn (mut app Workbench) receive_reference_sites(update Update) {
	app.references.busy = false
	if update.err != '' {
		app.discard_result_selection(.references)
		app.references.note = update.err
		return
	}
	app.clear_reference_page()
	app.references.rows = update.references.references
	app.references.total = update.references.total
	app.references.cursor = update.cursor
	app.references.loaded = true
	app.restore_result_selection(.references)
	if app.references.total == 0 {
		app.references.note = 'No recovered references match this address.'
	}
}

fn (app &Workbench) function_index(address string) int {
	for index, function in app.functions {
		if function.address == address {
			return index
		}
	}
	return -1
}

fn (app &Workbench) selected_reference() ?ReferenceSite {
	index := app.references.selected
	if index < 0 || index >= app.references.rows.len {
		return none
	}
	return app.references.rows[index]
}

fn (site ReferenceSite) target_location() string {
	return if site.target_address != '' { site.target_address } else { site.slot_address }
}

fn (app &Workbench) target_function(site ReferenceSite) int {
	if site.target_address == '' {
		return -1
	}
	index := app.function_index(site.target_address)
	if index < 0 && site.kind in ['branch', 'jump', 'indirect-jump', 'switch'] {
		return app.function_index(site.function_address)
	}
	return index
}

fn (mut app Workbench) open_reference_location(index int, address string) {
	if index < 0 {
		return
	}
	app.page = .code
	app.select_function(index)
	app.listing_site = address
	app.reveal_listing_site = true
}

fn (mut app Workbench) handle_reference_event(event string) bool {
	match event {
		'workspace-references' { app.show_references() }
		'references-selection' { app.references_for_selection() }
		reference_address_id {
			if !app.references.busy {
				app.references.address = ui2.text(reference_address_id)
				app.clear_reference_page()
			}
		}
		'reference-search' { app.request_reference_sites(0) }
		'reference-to', 'reference-from', 'reference-function' {
			if !app.references.busy {
				app.references.direction = match event {
					'reference-from' { ReferenceDirection.from }
					'reference-function' { ReferenceDirection.function }
					else { ReferenceDirection.to }
				}
				app.clear_reference_page()
				if app.references.address != '' {
					app.request_reference_sites(0)
				}
			}
		}
		'reference-prev' {
			if app.references.cursor >= reference_page_size {
				app.request_reference_sites(app.references.cursor - reference_page_size)
			}
		}
		'reference-next' {
			next := app.references.cursor + reference_page_size
			if next < app.references.total {
				app.request_reference_sites(next)
			}
		}
		'reference-open-source', 'reference-open-target', 'reference-pivot' {
			if !app.references.busy {
				if site := app.selected_reference() {
					match event {
						'reference-open-source' {
							app.open_reference_location(app.function_index(site.function_address),
								site.address)
						}
						'reference-open-target' {
							index := app.target_function(site)
							if index >= 0 {
								app.open_reference_location(index, site.target_address)
							} else {
								app.open_memory_at(site.target_location())
							}
						}
						else {
							location := site.target_location()
							if location != '' {
								app.references.address = location
								app.references.direction = .to
								app.clear_reference_page()
								app.request_reference_sites(0)
							}
						}
					}
				}
			}
		}
		else {
			if !event.starts_with('reference-row:') {
				return false
			}
			index := event.all_after(':').int()
			if !app.references.busy && index >= 0 && index < app.references.rows.len {
				app.references.selected = index
			}
		}
	}
	return true
}

// The listing includes block headers and CFG arrows as well as instructions.
// Match an instruction's complete address column before selecting its line.
fn listing_reference_range(text string, address string) ?(int, ui2.TextSelection) {
	mut offset := 0
	for number, line in text.split('\n') {
		count := line.runes().len
		if line.starts_with('  ${address}  ') {
			return number, ui2.TextSelection{ anchor: offset + 2, caret: offset + count }
		}
		offset += count + 1
	}
	return none
}

fn (mut app Workbench) schedule_listing_reveal(id string) {
	if !app.reveal_listing_site || app.listing.text == '' {
		return
	}
	app.reveal_listing_site = false
	line, selection := listing_reference_range(app.listing.text, app.listing_site) or { return }
	location, length := ui2.code_editor_selection_to_native(app.listing.text, selection)
	metrics := ui2.code_editor_metrics(ui2.CodeEditorConfig{ font_size: code_font_size })
	offset := if line > 2 { f64(line - 2) * metrics.line_height } else { 0.0 }
	ui2.after(0.015, fn [id, offset, location, length] () {
		ui2.scroll_to_offset(ui2.code_editor_scroll_id(id), offset)
		ui2.text_area_set_selection(ui2.code_editor_text_id(id), location, length)
	})
}
