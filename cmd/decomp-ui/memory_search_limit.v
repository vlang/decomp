module main

import math
import os
import strconv

const memory_search_match_limit_id = 'memory-search-match-limit'
const memory_search_limit_preference = 'memory-search-match-limit'

fn parse_memory_match_limit(input string) !int {
	text := input.trim_space()
	if text == '' { return 0 }
	if text.bytes().any(it < `0` || it > `9`) {
		return error('Enter a positive match limit or leave it blank for unlimited results.')
	}
	value := strconv.parse_uint(text, 10, 31) or {
		return error('Match limit must be between 1 and 2147483647.')
	}
	if value == 0 {
		return error('Enter a positive match limit or leave it blank for unlimited results.')
	}
	return int(value)
}

fn (view &MemorySearchView) memory_result_request(bulk bool) !ServiceRequest {
	request := view.validated_memory_request()!
	max_matches := if bulk { parse_memory_match_limit(view.match_limit)! } else { 0 }
	return ServiceRequest{ ...request, max_matches: max_matches }
}

fn (request &ServiceRequest) memory_page_request(resume string, size int, count int) ServiceRequest {
	remaining := request.max_matches - count
	limit := if request.max_matches > 0 { math.min(size, remaining) } else { size }
	return ServiceRequest{
		...request
		resume:        resume
		limit:         limit
		stop_at_limit: request.max_matches > 0 && limit == remaining
	}
}

fn (request &ServiceRequest) memory_limit_reached(count int, page &ServiceMemorySearch) bool {
	return page.limit_reached || (request.max_matches > 0 && count >= request.max_matches && page.next != '')
}

fn (mut app Workbench) load_memory_match_limit() {
	path := os.join_path(app.preference_dir, memory_search_limit_preference)
	text := os.read_file(path) or { return }
	parse_memory_match_limit(text) or { return }
	app.memory_search.match_limit = text.trim_space()
}

fn (mut app Workbench) edit_memory_match_limit(text string) {
	app.memory_search.match_limit = text
	app.memory_search.note = ''
	parse_memory_match_limit(text) or {
		app.memory_search.note = err.msg()
		return
	}
	app.save_memory_match_limit() or {
		app.memory_search.note = 'Could not save the match limit.'
	}
}

fn (app &Workbench) save_memory_match_limit() ! {
	if app.preference_dir == '' { return }
	os.mkdir_all(app.preference_dir, mode: 0o700)!
	path := os.join_path(app.preference_dir, memory_search_limit_preference)
	write_memory_search_file(path, app.memory_search.match_limit.trim_space() + '\n')!
}
