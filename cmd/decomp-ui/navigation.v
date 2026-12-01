module main

import ui2

const navigation_limit = 100

struct NavigationPoint {
	page          WorkbenchPage
	function      string
	address       string
	selection     string
	query         string
	category      string
	cursor        int
	direction     ReferenceDirection
	encoding      StringEncodingFilter
	referenced    bool
	calls         bool
	parameter     int = -1
	frame         bool
	instruction   bool
	memory_anchor ?u64
	memory_ranges []MemorySelection
}

struct NavigationHistory {
mut:
	back    []NavigationPoint
	forward []NavigationPoint
	pending ?NavigationPoint
}

fn (app &Workbench) navigation_point() NavigationPoint {
	function := app.selected_function_address()
	return match app.page {
		.code {
			address := if app.listing_site != '' { app.listing_site } else { function }
			NavigationPoint{ page: app.page, function: function, address: address }
		}
		.instruction_info {
			NavigationPoint{ page: app.page, function: function, address: app.instruction_info.address, selection: app.instruction_info.function_address }
		}
		.memory {
			memory := &app.memory
			address := if wanted := memory.wanted {
				memory_location(wanted, memory.wanted_file)
			} else if memory.region >= 0 {
				memory_location(memory.selection, memory.file)
			} else {
				''
			}
			NavigationPoint{
				page:          app.page
				function:      function
				address:       address
				memory_anchor: memory.selection_anchor
				memory_ranges: memory.match_selection
			}
		}
		.sections {
			view := &app.sections
			selection := if row := app.selected_section() { row.index.str() } else { '' }
			NavigationPoint{
				page:      app.page
				function:  function
				query:     view.applied_query
				category:  view.applied_category
				cursor:    view.cursor
				selection: selection
			}
		}
		.defined_data {
			view := &app.defined_data
			row := app.selected_defined_data() or { DefinedDataRow{} }
			NavigationPoint{
				page:      app.page
				function:  function
				query:     view.applied_query
				category:  view.applied_category
				cursor:    view.cursor
				selection: row.address
			}
		}
		.relocations {
			view := &app.relocations
			selection := if row := app.selected_relocation() { row.index.str() } else { '' }
			NavigationPoint{
				page:      app.page
				function:  function
				query:     view.applied_query
				category:  view.applied_category
				cursor:    view.cursor
				selection: selection
			}
		}
		.references {
			view := &app.references
			selection := if site := app.selected_reference() {
				reference_navigation_key(site)
			} else {
				''
			}
			NavigationPoint{
				page:      app.page
				function:  function
				address:   view.applied_address
				direction: view.applied_direction
				cursor:    view.applied_cursor
				selection: if view.busy { '' } else { selection }
			}
		}
		.control_flow {
			flow := &app.flow
			selection := if flow.address == function && flow.selected >= 0 && flow.selected < flow.layout.nodes.len {
				flow.layout.nodes[flow.selected].address
			} else {
				''
			}
			NavigationPoint{ page: app.page, function: function, selection: selection, calls: flow.show_calls }
		}
		.comments {
			view := &app.comments
			row := app.selected_comment() or { ProgramTextHit{} }
			NavigationPoint{
				page:      app.page
				function:  function
				query:     view.applied_query
				category:  view.applied_category
				cursor:    view.cursor
				address:   row.address
				selection: row.kind
			}
		}
		.annotations {
			view := &app.annotations
			address := if view.data_address != '' { view.data_address } else { view.instruction }
			NavigationPoint{
				page:        app.page
				function:    function
				address:     address
				instruction: view.instruction != ''
				parameter:   if view.parameter_mode { view.parameter.index } else { -1 }
				frame:       view.frame_mode
				selection:   if view.frame_mode { view.frame.key } else { '' }
			}
		}
		.symbols {
			view := &app.symbol_browser
			selection := if symbol := app.selected_symbol() {
				symbol_navigation_key(symbol)
			} else {
				''
			}
			NavigationPoint{
				page:      app.page
				function:  function
				query:     view.applied_query
				category:  view.category
				cursor:    view.applied_cursor
				selection: if view.busy { '' } else { selection }
			}
		}
		.strings {
			view := &app.string_browser
			selection := if view.selected >= 0 {
				'${view.details.address}:${view.details.kind}'
			} else {
				''
			}
			NavigationPoint{
				page:       app.page
				function:   function
				query:      view.applied_query
				encoding:   view.encoding
				referenced: view.referenced_only
				cursor:     view.applied_cursor
				selection:  if view.pending == .page { '' } else { selection }
			}
		}
		.bookmarks {
			view := &app.bookmarks
			selection := if view.selected >= 0 && view.selected < view.rows.len {
				bookmark_navigation_key(view.rows[view.selected])
			} else {
				''
			}
			NavigationPoint{ page: app.page, function: function, selection: selection }
		}
		else { NavigationPoint{ page: app.page, function: function } }
	}
}

fn reference_navigation_key(site ReferenceSite) string {
	case_index := site.case_index or { -1 }
	return '${site.function_address}:${site.address}:${site.target_address}:${site.slot_address}:${site.kind}:${site.width}:${case_index}'
}

fn symbol_navigation_key(symbol WorkbenchSymbol) string {
	return '${symbol.kind}:${symbol.address}:${symbol.slot}:${symbol.ordinal}:${symbol.name.len}:${symbol.name}${symbol.library.len}:${symbol.library}${symbol.version}'
}

fn bookmark_navigation_key(mark Bookmark) string {
	return '${mark.address}:${mark.kind}:${mark.category}'
}

fn (mut history NavigationHistory) record(before NavigationPoint, after NavigationPoint) {
	if before == after { return }
	if history.back.len == navigation_limit {
		history.back.delete(0)
	}
	history.back << before
	history.forward.clear()
}

fn (app &Workbench) can_navigate(forward bool) bool {
	if app.format == '' || app.annotations.busy || app.project_types.refreshing_project()
		|| app.analysis_overrides.refreshing_project() {
		return false
	}
	stack := if forward { app.history.forward } else { app.history.back }
	if stack.len == 0 { return false }
	// These browsers allow only one outstanding request. Keep the destination
	// on its stack until its browser can accept the restored query.
	return match stack.last().page {
		.references { !app.references.busy }
		.sections { !app.sections.busy }
		.defined_data { !app.defined_data.busy }
		.relocations { !app.relocations.busy }
		.comments { !app.comments.busy }
		.symbols { !app.symbol_browser.busy }
		.strings { app.string_browser.pending == .idle }
		.bookmarks { !app.bookmarks.busy }
		else { true }
	}
}

fn (mut app Workbench) navigate_history(forward bool) {
	if !app.can_navigate(forward) { return }
	current := app.navigation_point()
	destination := if forward { app.history.forward.pop() } else { app.history.back.pop() }
	if forward {
		app.history.back << current
	} else {
		app.history.forward << current
	}
	app.restore_navigation(destination)
}

fn (mut app Workbench) restore_navigation(point NavigationPoint) {
	app.history.pending = none
	// Select the function first, then restore the destination's own address or
	// scope before its analysis request is queued.
	app.page = .code
	index := app.function_index(point.function)
	if index >= 0 { app.select_function(index) }
	app.page = point.page
	match point.page {
		.code {
			app.listing_site = point.address
			app.reveal_listing_site = point.address != ''
		}
		.instruction_info { app.show_instruction_info(point.address, point.selection) }
		.memory {
			app.memory.selection_anchor = point.memory_anchor
			app.memory.match_selection = point.memory_ranges
			if target := parse_memory_location(point.address) {
				app.inspect_memory_space(target.address, target.file)
			} else {
				app.request_memory_map()
			}
		}
		.references {
			view := &app.references
			reload := view.applied_address != point.address || view.applied_direction != point.direction
				|| view.applied_cursor != point.cursor || !view.loaded
			app.references.address = point.address
			app.references.direction = point.direction
			app.history.pending = point
			if point.address != '' && reload {
				app.clear_reference_page()
				app.request_reference_sites(point.cursor)
			} else {
				if point.address == '' {
					app.clear_reference_page()
					app.references.applied_address = ''
				}
				app.restore_result_selection(.references)
			}
		}
		.control_flow {
			relayout := app.flow.show_calls != point.calls
			app.flow.show_calls = point.calls
			app.history.pending = point
			if app.flow.address == app.selected_function_address() {
				if relayout { app.flow.layout = layout_control_flow(app.flow.graph, point.calls) }
				app.restore_result_selection(.control_flow)
			} else {
				app.request_control_flow()
			}
		}
		.call_tree { app.ensure_call_tree() }
		.function_tags { app.load_function_tags() }
		.comments {
			view := &app.comments
			reload := !view.loaded || view.applied_query != point.query
				|| view.applied_category != point.category || view.cursor != point.cursor
			app.comments.query = point.query
			app.comments.category = point.category
			app.history.pending = point
			if reload {
				app.request_comments(point.cursor)
			} else {
				app.restore_result_selection(.comments)
				app.request_comment_details()
			}
		}
		.annotations {
			if point.address != '' && !point.instruction {
				app.show_data_annotations(point.address)
			} else {
				app.show_annotations(point.address)
				app.annotations.parameter_mode = point.parameter >= 0
				if point.parameter >= 0 && app.annotations.parameter.index != point.parameter {
					if app.displayed_parameters.len == 0 {
						app.annotations.parameter.index = point.parameter
					} else {
						app.select_parameter(point.parameter)
					}
				}
				app.annotations.frame_mode = point.frame
				if point.frame && app.annotations.frame.key != point.selection {
					app.annotations.frame.key = point.selection
					if slot := app.selected_frame_slot() { app.select_frame_slot(slot) }
				}
			}
		}
		.relocations {
			view := &app.relocations
			reload := !view.loaded || view.applied_query != point.query
				|| view.applied_category != point.category || view.cursor != point.cursor
			app.relocations.query = point.query
			app.relocations.category = point.category
			app.history.pending = point
			if reload {
				app.request_relocations(point.cursor)
			} else {
				app.restore_result_selection(.relocations)
			}
		}
		.sections {
			view := &app.sections
			reload := !view.loaded || view.applied_query != point.query
				|| view.applied_category != point.category || view.cursor != point.cursor
			app.sections.query = point.query
			app.sections.category = point.category
			app.history.pending = point
			if reload {
				app.request_sections(point.cursor)
			} else {
				app.restore_result_selection(.sections)
				app.request_section_details()
			}
		}
		.defined_data {
			view := &app.defined_data
			reload := !view.loaded || view.applied_query != point.query
				|| view.applied_category != point.category || view.cursor != point.cursor
			app.defined_data.query = point.query
			app.defined_data.category = point.category
			app.history.pending = point
			if reload {
				app.request_defined_data(point.cursor)
			} else {
				app.restore_result_selection(.defined_data)
				app.request_defined_data_details()
			}
		}
		.symbols {
			view := &app.symbol_browser
			reload := !view.loaded || view.applied_query != point.query || view.category != point.category || view.cursor != point.cursor
			app.symbol_browser.query = point.query
			app.symbol_browser.category = point.category
			app.history.pending = point
			if reload {
				app.request_symbols_page(point.cursor)
			} else {
				app.restore_result_selection(.symbols)
			}
		}
		.strings {
			view := &app.string_browser
			reload := !view.loaded || view.applied_query != point.query || view.encoding != point.encoding
				|| view.referenced_only != point.referenced || view.cursor != point.cursor
			app.string_browser.query = point.query
			app.string_browser.encoding = point.encoding
			app.string_browser.referenced_only = point.referenced
			app.history.pending = point
			if reload {
				app.request_strings_page(point.cursor)
			} else {
				app.restore_result_selection(.strings)
			}
		}
		.bookmarks {
			app.history.pending = point
			if app.bookmarks.loaded {
				app.restore_result_selection(.bookmarks)
			} else {
				app.load_bookmarks()
			}
		}
		.function_comparison { app.start_function_matching() }
		.types { app.ensure_project_types() }
		.analysis_overrides { app.ensure_analysis_overrides() }
		else {}
	}
}

fn (mut app Workbench) discard_result_selection(page WorkbenchPage) {
	point := app.history.pending or { return }
	if point.page == page { app.history.pending = none }
}

fn (mut app Workbench) restore_result_selection(page WorkbenchPage) {
	point := app.history.pending or { return }
	if point.page != page { return }
	app.history.pending = none
	match page {
		.references {
			app.references.selected = app.references.rows.map(reference_navigation_key(it)).index(point.selection)
		}
		.control_flow {
			index := app.flow.layout.nodes.map(it.address).index(point.selection)
			app.flow.selected = if index >= 0 { index } else { app.flow.layout.entry }
			app.flow.reveal = true
		}
		.comments {
			for index, row in app.comments.result.matches {
				if row.kind != point.selection || row.address != point.address { continue }
				app.select_comment(index)
				y := f64(index) * comment_row_height
				if y < app.comments.scroll || y + comment_row_height > app.comments.scroll + app.comments.viewport {
					app.comments.scroll = y
					ui2.scroll_to_offset(comments_list_id, y)
				}
				break
			}
		}
		.relocations {
			index := app.relocations.result.rows.map(it.index.str()).index(point.selection)
			if index >= 0 {
				app.relocations.selected = index
				y := f64(index) * relocation_row_height
				if y < app.relocations.scroll || y + relocation_row_height > app.relocations.scroll + app.relocations.viewport {
					app.relocations.scroll = y
					ui2.scroll_to_offset(relocations_list_id, y)
				}
			}
		}
		.sections {
			index := app.sections.result.rows.map(it.index.str()).index(point.selection)
			if index >= 0 {
				app.select_section(index)
				y := f64(index) * section_row_height
				if y < app.sections.scroll || y + section_row_height > app.sections.scroll + app.sections.viewport {
					app.sections.scroll = y
					ui2.scroll_to_offset(section_list_id, y)
				}
			}
		}
		.defined_data {
			index := app.defined_data.result.rows.map(it.address).index(point.selection)
			if index >= 0 {
				app.select_defined_data(index)
				y := f64(index) * defined_data_row_height
				if y < app.defined_data.scroll || y + defined_data_row_height > app.defined_data.scroll + app.defined_data.viewport {
					app.defined_data.scroll = y
					ui2.scroll_to_offset(defined_data_list_id, y)
				}
			}
		}
		.symbols {
			index := app.symbol_browser.rows.map(symbol_navigation_key(it)).index(point.selection)
			if index >= 0 { app.symbol_browser.selected = index }
		}
		.strings {
			index := app.string_browser.rows.map('${it.address}:${it.kind}').index(point.selection)
			if index >= 0 { app.select_recovered_string(index) }
		}
		.bookmarks {
			index := app.bookmarks.rows.map(bookmark_navigation_key(it)).index(point.selection)
			if index >= 0 && app.bookmarks.selected != index { app.select_bookmark(index) }
		}
		else {}
	}
}

fn navigation_button(app &Workbench, frame ui2.Rect, forward bool) ui2.Element {
	id := if forward { 'navigation-forward' } else { 'navigation-back' }
	title := if forward { 'Forward' } else { 'Back' }
	shortcut := if forward { ']' } else { '[' }
	return ui2.Element{
		...workspace_button(id, if forward { '→' } else { '←' }, frame, false, app.can_navigate(forward))
		accessibility_label: title
		tooltip:             '${title} (Command or Control + ${shortcut})'
	}
}
