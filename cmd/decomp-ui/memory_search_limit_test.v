module main

import os
import rand

fn capped_search_matches(start int, count int) []ServiceMemoryBytes {
	return []ServiceMemoryBytes{len: count, init: ServiceMemoryBytes{
		address: '0x${start + index:x}'
		hex:     '61'
		length:  1
	}}
}

fn test_memory_match_limit_stays_with_applied_search_across_pages_and_filter_replay() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.pattern = '61'
	app.edit_memory_match_limit('102')
	app.request_memory_search(.first)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success && request.limit == 100 && !request.stop_at_limit
	first := capped_search_matches(0x4000, 100)
	last := capped_search_matches(0x4064, 2)
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: first, next: '0x4064' } })
	assert !app.memory_search.limit_reached
	app.edit_memory_match_limit('3')
	app.request_memory_search(.next)
	assert app.requests.try_pop(mut request) == .success && request.resume == '0x4064' && request.limit == 2
	assert request.stop_at_limit
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: last, limit_reached: true } })
	assert app.memory_search.limit_reached && app.memory_search.result.next == ''
	assert app.memory_search.result.matches == last
	app.edit_memory_match_filter('61')
	assert app.requests.try_pop(mut request) == .success && request.limit == 102 && request.stop_at_limit
	mut replay := first.clone()
	replay << last
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: replay, limit_reached: true }
	})
	assert app.memory_search.table.complete && app.memory_search.visible_matches().len == 102
	assert app.requests.try_pop(mut request) != .success
	app.edit_memory_match_filter('')
	app.request_memory_search(.first)
	assert app.requests.try_pop(mut request) == .success && request.limit == 3 && request.stop_at_limit
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: first[..2] } })
	assert app.memory_search.previous.len == 0 && !app.memory_search.limit_reached
}

fn test_combining_memory_searches_caps_each_replay_before_set_operations() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.pattern = '61'
	app.memory_search.match_limit = '505'
	app.memory_search.bulk_request = ServiceRequest{ pattern: '61', op: 'search_memory', max_matches: 102 }
	first := capped_search_matches(0x4000, 100)
	app.memory_search.result = ServiceMemorySearch{ matches: first, next: '0x4064' }
	app.memory_search.removed_matches['0x4000'] = true
	app.start_memory_merge(.add)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success && request.limit == 102 && request.stop_at_limit
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: capped_search_matches(0x4000, 102), limit_reached: true }
	})
	assert app.requests.try_pop(mut request) == .success && request.limit == 500 && request.resume == ''
	assert !request.stop_at_limit
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: capped_search_matches(0x5000, 500), next: '0x51f4' }
	})
	assert app.requests.try_pop(mut request) == .success && request.limit == 5 && request.resume == '0x51f4'
	assert request.stop_at_limit
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: capped_search_matches(0x51f4, 5), limit_reached: true }
	})
	assert app.memory_search.combined && app.memory_search.limit_reached
	assert app.memory_search.combined_rows.len == 606
	assert app.memory_search.combined_rows.first().address == '0x4001'
	assert app.memory_search.combined_rows.last().address == '0x51f8'
	assert app.requests.try_pop(mut request) != .success
}

fn test_memory_match_limit_preserves_last_valid_preference() {
	dir := os.join_path(os.temp_dir(), 'decomp-search-limit-${rand.uuid_v4()}')
	defer { os.rmdir_all(dir) or {} }
	mut first := Workbench{ preference_dir: dir }
	first.edit_memory_match_limit(' 2147483647 ')
	first.edit_memory_match_limit('2147483648')
	assert first.memory_search.note != ''
	mut next := Workbench{ preference_dir: dir }
	next.load_memory_match_limit()
	assert next.memory_search.match_limit == '2147483647'
	first.edit_memory_match_limit('')
	next.load_memory_match_limit()
	assert next.memory_search.match_limit == ''
}
