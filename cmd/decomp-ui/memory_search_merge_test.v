module main

fn test_memory_merge_operations_use_address_and_keep_longer_shared_matches() {
	mut merge := MemorySearchMerge{
		current:  {
			'0x2':  ServiceMemoryBytes{ address: '0x2', length: 1 }
			'0xf':  ServiceMemoryBytes{ address: '0xf', length: 1 }
			'0x10': ServiceMemoryBytes{ address: '0x10', length: 2 }
		}
		incoming: {
			'0xf':  ServiceMemoryBytes{ address: '0xf', length: 3 }
			'0x10': ServiceMemoryBytes{ address: '0x10', length: 2, value: 'new' }
			'0x11': ServiceMemoryBytes{ address: '0x11', length: 1 }
		}
	}
	merge.operation = .add
	assert merge.results().map(it.address) == ['0x2', '0xf', '0x10', '0x11']
	merge.operation = .intersect
	shared := merge.results()
	assert shared.map(it.address) == ['0xf', '0x10']
	assert shared.map(it.length) == [3, 2]
	assert shared[1].value == ''
	merge.operation = .xor
	assert merge.results().map(it.address) == ['0x2', '0x11']
	merge.operation = .current_only
	assert merge.results().map(it.address) == ['0x2']
	merge.operation = .new_only
	assert merge.results().map(it.address) == ['0x11']
}

fn test_memory_merge_replays_the_applied_query_and_drains_both_searches() {
	mut app := Workbench{ format: 'ELF', page: .memory_search }
	app.memory_search.pattern = '5a'
	first := ServiceMemoryBytes{ address: '0x1000', length: 1 }
	second := ServiceMemoryBytes{ address: '0x1001', length: 1 }
	old_page := ServiceMemorySearch{ matches: [first], next: second.address }
	app.request_memory_search(.first)
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	app.receive_memory_search(Update{ memory_search: old_page })
	app.memory_search.pattern = '5a 5a'
	app.memory_search.query_edited()
	app.request_memory_search(.next)
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '5a' && request.resume == second.address
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [second] } })

	app.memory_search.removed_matches[second.address] = true
	app.memory_search.add_find_match(ServiceMemoryBytes{ address: '0x1003', length: 2 })
	app.start_memory_merge(.add)
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '5a' && request.resume == ''
	app.receive_memory_search(Update{ memory_search: old_page })
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '5a' && request.resume == second.address
	app.receive_memory_search(Update{ memory_search: ServiceMemorySearch{ matches: [second] } })
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '5a 5a' && request.resume == ''
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{
			matches: [ServiceMemoryBytes{ ...first, length: 2 }]
			next:    '0x1002'
		}
	})
	assert app.requests.try_pop(mut request) == .success
	assert request.pattern == '5a 5a' && request.resume == '0x1002'
	app.receive_memory_search(Update{
		memory_search: ServiceMemorySearch{ matches: [ServiceMemoryBytes{ address: '0x1002', length: 2 }] }
	})
	assert app.memory_search.combined
	assert app.memory_search.result.matches.map(it.address) == ['0x1000', '0x1002', '0x1003']
	assert app.memory_search.result.matches.map(it.length) == [2, 2, 2]
	assert app.memory_search.recent[0].pattern == '5a 5a'

	app.start_memory_merge(.current_only)
	assert app.requests.try_pop(mut request) == .success
	app.handle_memory_search_event('memory-search-combine-cancel')
	app.receive_memory_search(Update{})
	assert app.memory_search.note == 'Search combination cancelled.'
	assert !app.memory_search.busy && app.memory_search.result.matches.len == 3
	assert app.requests.try_pop(mut request) == .not_ready
}
