module main

fn test_debug_adapter_parses_fragmented_and_adjacent_frames() {
	first := '{"type":"event","event":"stopped","body":{"threadId":42,"description":"Stopped · signal"}}'
	second := '{"type":"response","request_seq":7,"success":true,"command":"readMemory"}'
	header := 'Content-Length: ${first.len}\r\n\r\n'
	mut stream := header + first[..17]
	partial, missing := debug_parse_message(stream) or { panic(err) }
	assert partial.kind == '' && missing == 0
	stream += first[17..] + 'Content-Length: ${second.len}\r\n\r\n' + second
	event, consumed := debug_parse_message(stream) or { panic(err) }
	assert event.event == 'stopped' && event.body.thread == 42 && event.body.description == 'Stopped · signal'
	response, remainder := debug_parse_message(stream[consumed..]) or { panic(err) }
	assert response.request_seq == 7 && response.command == 'readMemory' && consumed + remainder == stream.len
	stream = 'Content-Length: 20000000\r\n\r\n'
	if _, _ := debug_parse_message(stream) { panic('An oversized debugger frame was accepted') }
}

fn test_debug_memory_resolves_live_addresses_and_compares_successive_reads() {
	mut view := DebugMemoryView{ image_base: u64(0x100000000), address: '+0x4000', length: '3' }
	request := view.read_request() or { panic(err) }
	assert request.address == 0x100004000 && request.count == 3
	view.apply(&DebugMemoryUpdate{ address: request.address, bytes: [u8(1), 2, 3], complete: true })
	view.apply(&DebugMemoryUpdate{ address: request.address, bytes: [u8(1), 9, 3], complete: true })
	assert view.changes == [false, true, false]
	view.apply(&DebugMemoryUpdate{ address: request.address + 1, bytes: [u8(0), 0], complete: true })
	assert view.changes == [false, false]
	view.address = '0xffffffffffffffff'
	if _ := view.read_request() { panic('An overflowing read was accepted') }
	view.image_base = none
	view.address = '+0x4000'
	if _ := view.read_request() { panic('An offset without an image base was accepted') }
}
