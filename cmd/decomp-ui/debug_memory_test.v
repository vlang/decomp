module main

import debugger

fn test_debug_memory_resolves_live_addresses_and_compares_successive_reads() {
	mut view := DebugMemoryView{ image_base: u64(0x100000000), address: '+0x4000', length: '3' }
	request := view.read_request() or { panic(err) }
	assert request.address == 0x100004000 && request.count == 3
	view.apply(&debugger.Update{ address: request.address, bytes: [u8(1), 2, 3], complete: true })
	view.apply(&debugger.Update{ address: request.address, bytes: [u8(1), 9, 3], complete: true })
	assert view.changes == [false, true, false]
	view.apply(&debugger.Update{ address: request.address + 1, bytes: [u8(0), 0], complete: true })
	assert view.changes == [false, false]
	assert view.trace.records.len == 3
	view.address = '0xffffffffffffffff'
	if _ := view.read_request() { panic('An overflowing read was accepted') }
	view.image_base = none
	view.address = '+0x4000'
	if _ := view.read_request() { panic('An offset without an image base was accepted') }
}

fn test_debug_memory_history_keeps_captured_state_separate_from_live_updates() {
	mut view := DebugMemoryView{ phase: .stopped }
	view.apply(&debugger.Update{ snapshot: debugger.Snapshot{ thread_id: 1, reason: 'first' } })
	view.history_index = 0
	view.apply(&debugger.Update{ snapshot: debugger.Snapshot{ thread_id: 2, reason: 'second' } })
	assert view.live.thread_id == 2
	assert view.displayed_snapshot().thread_id == 1
	view.history_index = -1
	assert view.displayed_snapshot().thread_id == 2
}
