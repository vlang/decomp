module main

fn (mut app Workbench) request_memory_repeat(backward bool) bool {
	if app.format == '' || app.page !in [.code, .memory] || app.memory_search.recent.len == 0 {
		return false
	}
	if app.memory_search.busy { return true }
	origin := app.go_to_origin()
	if origin.address == '' { return false }

	query := app.memory_search.recent.first()
	move := if backward { MemorySearchMove.find_previous } else { MemorySearchMove.find_next }
	app.memory_search.move = move
	app.memory_search.busy = true
	app.memory_search.repeat_origin = origin
	app.requests <- ServiceRequest{
		...query.search_request()
		op:              'find_memory'
		scope:           move.scope()
		origin:          query.navigation_origin(origin.address)
		find_in_listing: origin.page == .code
	}
	return true
}

fn (mut app Workbench) receive_memory_repeat(origin &NavigationPoint, update Update) {
	if app.go_to.open || app.function_tags.deleting || app.go_to_origin() != *origin { return }
	if update.err != '' {
		app.status = update.err
		return
	}
	if update.memory_search.matches.len == 0 {
		app.status = app.memory_search.move.miss_message(origin.address)
		return
	}
	hit := update.memory_search.matches[0]
	index := if update.jump_results.matches.len == 1 {
		app.function_index(update.jump_results.matches[0].function_address)
	} else {
		-1
	}
	if index >= 0 {
		app.open_reference_location(index, hit.address)
	} else {
		app.open_memory_at(hit.address)
	}
	app.history.record(*origin, app.navigation_point())
	app.status = 'Found a memory match at ${hit.address}.'
}
