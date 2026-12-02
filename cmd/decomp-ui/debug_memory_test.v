module main

import debugger
import ui2

fn test_debug_adapter_parses_fragmented_and_adjacent_frames() {
	first := '{"type":"event","event":"stopped","body":{"threadId":42,"description":"Stopped · signal"}}'
	second := '{"type":"response","request_seq":7,"success":true,"command":"readMemory"}'
	header := 'Content-Length: ${first.len}\r\n\r\n'
	mut stream := header + first[..17]
	partial, missing := debugger.parse_message(stream) or { panic(err) }
	assert partial.kind == '' && missing == 0
	stream += first[17..] + 'Content-Length: ${second.len}\r\n\r\n' + second
	event, consumed := debugger.parse_message(stream) or { panic(err) }
	assert event.event == 'stopped' && event.body.thread == 42 && event.body.description == 'Stopped · signal'
	response, remainder := debugger.parse_message(stream[consumed..]) or { panic(err) }
	assert response.request_seq == 7 && response.command == 'readMemory' && consumed + remainder == stream.len
	stream = 'Content-Length: 20000000\r\n\r\n'
	if _, _ := debugger.parse_message(stream) { panic('An oversized debugger frame was accepted') }
}

fn test_debug_memory_resolves_live_addresses_and_compares_successive_reads() {
	mut view := DebugMemoryView{ image_base: u64(0x100000000), address: '+0x4000', length: '3' }
	request := view.read_request() or { panic(err) }
	assert request.address == 0x100004000 && request.count == 3
	view.apply(&debugger.Update{ address: request.address, bytes: [u8(1), 2, 3], complete: true })
	view.apply(&debugger.Update{ address: request.address, bytes: [u8(1), 9, 3], complete: true })
	assert view.changes == [false, true, false]
	view.apply(&debugger.Update{ address: request.address + 1, bytes: [u8(0), 0], complete: true })
	assert view.changes == [false, false]
	view.address = '0xffffffffffffffff'
	if _ := view.read_request() { panic('An overflowing read was accepted') }
	view.image_base = none
	view.address = '+0x4000'
	if _ := view.read_request() { panic('An offset without an image base was accepted') }
}

fn test_debug_history_keeps_selected_stop_when_live_history_evicts() {
	mut view := DebugMemoryView{ history: -1 }
	for stop in 1 .. debugger.snapshot_limit + 1 {
		view.apply(&debugger.Update{ snapshot: debugger.Snapshot{ stop_id: u64(stop) } })
	}
	view.history = 10
	selected := view.snapshot().stop_id
	view.apply(&debugger.Update{ snapshot: debugger.Snapshot{ stop_id: u64(debugger.snapshot_limit + 1) } })
	assert view.snapshot().stop_id == selected && view.history == 9
	view.history = 0
	view.apply(&debugger.Update{ snapshot: debugger.Snapshot{ stop_id: u64(debugger.snapshot_limit + 2) } })
	assert view.history == 0 && view.note.contains('evicted')
}

fn test_debug_history_disables_state_changes_and_mutations_invalidate_memory() {
	mut view := DebugMemoryView{ phase: .stopped, live: debugger.Snapshot{ stop_id: 1 } }
	assert view.live_stopped()
	view.history = 0
	assert !view.live_stopped()
	view.history = -1
	view.bytes = [u8(1), 2]
	view.trace.record(&debugger.Snapshot{ stop_id: 1 }) or { panic(err) }
	view.trace.record_memory(1, &debugger.Memory{ address: 0x100, bytes: [u8(1), 2] }) or { panic(err) }
	view.apply(&debugger.Update{ invalidate_memory: true, stop_id: 1 })
	assert view.bytes.len == 0 && view.trace.snapshots[0].memory.len == 0
}

fn test_debugger_controls_fit_narrow_and_wide_panels() {
	for width in [320.0, 480.0, 900.0] {
		for tab in ['memory', 'state', 'breakpoints', 'trace'] {
			app := Workbench{ debug_memory: DebugMemoryView{ tab: tab } }
			contents := app.debug_memory_contents(ui2.rect(0, 0, width, 860))
			for child in contents.children {
				assert child.frame.x >= 0 && child.frame.width > 0
				assert child.frame.x + child.frame.width <= width
				assert child.frame.y + child.frame.height <= 860
			}
			body := contents.children.last()
			for control in body.children {
				assert control.frame.x >= 0 && control.frame.width > 0
				assert control.frame.x + control.frame.width <= width
				assert control.frame.y + control.frame.height <= body.frame.height
			}
		}
	}
}

fn test_debugger_recovers_latest_stop_and_invalidation_after_queue_overflow() {
	mut view := DebugMemoryView{ phase: .running, reading: true, request_id: 7, live: debugger.Snapshot{ stop_id: 4 }, bytes: [u8(1)] }
	view.trace.record(&debugger.Snapshot{ stop_id: 4 }) or { panic(err) }
	view.trace.record_memory(4, &debugger.Memory{ address: 0x100, bytes: [u8(1)] }) or { panic(err) }
	view.apply(&debugger.Update{ phase: .stopped, current_stop_id: 5, completed_id: 7, memory_epoch: 1, stop_id: 4 })
	assert !view.reading && view.live_stopped()
	assert view.live.stop_id == 5 && view.bytes.len == 0 && view.trace.snapshots[0].memory.len == 0
}
