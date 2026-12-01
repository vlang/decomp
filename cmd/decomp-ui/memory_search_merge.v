module main

import math
import ui2

enum MemorySearchCombine {
	replace
	add
	intersect
	xor
	current_only
	new_only
}

struct MemorySearchMerge {
mut:
	operation       MemorySearchCombine
	new_query       ServiceRequest
	reading_current bool
	cancelled       bool
	replayed        int
	limit_reached   bool
	current         map[string]ServiceMemoryBytes
	incoming        map[string]ServiceMemoryBytes
}

fn (view &MemorySearchView) can_combine() bool {
	return view.result.next != '' || view.previous.len > 0
		|| view.find_order.any(it !in view.removed_matches)
		|| view.all_bulk_matches().any(it.address !in view.removed_matches)
}

fn (mut app Workbench) handle_memory_combine(event string) bool {
	if event == 'memory-search-combine' {
		if app.memory_search.can_combine() {
			app.memory_search.combine_menu = !app.memory_search.combine_menu
		}
		return true
	}
	operation := match event {
		'memory-search-combine:add' { MemorySearchCombine.add }
		'memory-search-combine:intersect' { MemorySearchCombine.intersect }
		'memory-search-combine:xor' { MemorySearchCombine.xor }
		'memory-search-combine:current' { MemorySearchCombine.current_only }
		'memory-search-combine:new' { MemorySearchCombine.new_only }
		else { return false }
	}
	app.start_memory_merge(operation)
	return true
}

fn (mut app Workbench) start_memory_merge(operation MemorySearchCombine) {
	view := &app.memory_search
	if app.format == '' || view.busy || view.pattern == '' || !view.has_search_scope()
		|| !view.can_combine() {
		return
	}
	query := view.memory_result_request(true) or {
		app.memory_search.note = err.msg()
		return
	}
	app.memory_search.combine_menu = false
	app.memory_search.show_recent = false
	app.memory_search.busy = true
	app.memory_search.merge = MemorySearchMerge{ operation: operation, new_query: query }

	if view.combined {
		app.memory_search.add_current_matches(view.combined_rows)
	} else if view.table.complete {
		app.memory_search.add_current_matches(view.table.bulk)
	} else {
		if saved := view.bulk_request {
			if view.result.next != '' || view.previous.len > 0 {
				app.memory_search.merge.reading_current = true
				app.request_memory_replay_page(saved, '', 0)
				return
			}
		}
		app.memory_search.add_current_matches(view.result.matches)
	}
	app.search_new_matches()
}

fn (mut view MemorySearchView) add_current_matches(matches []ServiceMemoryBytes) {
	for hit in matches {
		if hit.address !in view.removed_matches {
			view.merge.current[hit.address] = hit
		}
	}
}

fn (mut app Workbench) search_new_matches() {
	for address, hit in app.memory_search.find_matches {
		if address !in app.memory_search.removed_matches {
			app.memory_search.merge.current[address] = hit
		}
	}
	app.memory_search.merge.reading_current = false
	app.memory_search.merge.replayed = 0
	app.request_memory_replay_page(app.memory_search.merge.new_query, '', 0)
}

fn (mut app Workbench) request_memory_replay_page(query ServiceRequest, resume string, count int) {
	app.requests <- query.memory_page_request(resume, 500, count)
}

fn (mut app Workbench) receive_memory_merge(update Update) {
	if app.memory_search.merge.cancelled || update.err != '' {
		app.memory_search.note = if app.memory_search.merge.cancelled {
			'Search combination cancelled.'
		} else {
			update.err
		}
		app.memory_search.merge = MemorySearchMerge{}
		app.memory_search.busy = false
		return
	}
	page := update.memory_search
	app.memory_search.merge.replayed += page.matches.len
	count := app.memory_search.merge.replayed
	if app.memory_search.merge.reading_current {
		app.memory_search.add_current_matches(page.matches)
		if saved := app.memory_search.bulk_request {
			if saved.memory_limit_reached(count, &page) {
				app.memory_search.merge.limit_reached = true
			} else if page.next != '' {
				app.request_memory_replay_page(saved, page.next, count)
				return
			}
		}
		app.search_new_matches()
		return
	}
	for hit in page.matches {
		app.memory_search.merge.incoming[hit.address] = hit
	}
	limited := app.memory_search.merge.new_query.memory_limit_reached(count, &page)
	if page.next != '' && !limited {
		app.request_memory_replay_page(app.memory_search.merge.new_query, page.next, count)
		return
	}

	rows := app.memory_search.merge.results()
	limit_reached := limited || app.memory_search.merge.limit_reached || app.memory_search.limit_reached
	app.memory_search.merge = MemorySearchMerge{}
	app.memory_search.busy = false
	app.memory_search.remember_search()
	app.memory_search.clear_results()
	app.memory_search.limit_reached = limit_reached
	app.memory_search.combined = true
	app.memory_search.combined_rows = rows
	app.memory_search.highlights_dirty = true
	app.memory_search.result = app.memory_search.combined_page('')
	if rows.len == 0 { app.memory_search.note = 'The combined search has no matches.' }
	ui2.scroll_to_offset(memory_search_list_id, 0)
}

fn (merge &MemorySearchMerge) results() []ServiceMemoryBytes {
	mut hits := []ServiceMemoryBytes{}
	for address, current in merge.current {
		if incoming := merge.incoming[address] {
			if merge.operation in [.add, .intersect] {
				hits << if incoming.length > current.length { incoming } else { current }
			}
		} else if merge.operation in [.add, .xor, .current_only] {
			hits << current
		}
	}
	if merge.operation in [.add, .xor, .new_only] {
		for address, incoming in merge.incoming {
			if address !in merge.current {
				hits << incoming
			}
		}
	}
	hits.sort_with_compare(fn (a &ServiceMemoryBytes, b &ServiceMemoryBytes) int {
		return compare_memory_match_addresses(a.address, b.address)
	})
	return hits
}

fn (view &MemorySearchView) combined_page(resume string) ServiceMemorySearch {
	start := resume.int()
	end := math.min(start + memory_search_page_size, view.combined_rows.len)
	return ServiceMemorySearch{
		matches: view.combined_rows[start..end]
		next:    if end < view.combined_rows.len { end.str() } else { '' }
	}
}
