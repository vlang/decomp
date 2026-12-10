// SPDX-License-Identifier: MIT
module debugger

import encoding.base64
import json2

fn test_fragmented_and_adjacent_dap_frames() {
	first := '{"type":"event","event":"stopped","body":{"threadId":42,"description":"Stopped · signal"}}'
	second := '{"type":"response","request_seq":7,"success":true,"command":"readMemory"}'
	header := 'Content-Length: ${first.len}\r\n\r\n'
	mut stream := header + first[..17]
	partial, missing := parse_message(stream) or { panic(err) }
	assert partial.kind == '' && missing == 0
	stream += first[17..] + 'Content-Length: ${second.len}\r\n\r\n' + second
	event, consumed := parse_message(stream) or { panic(err) }
	assert event.event == 'stopped' && event.body.thread == 42 && event.body.description == 'Stopped · signal'
	response, remainder := parse_message(stream[consumed..]) or { panic(err) }
	assert response.request_seq == 7 && consumed + remainder == stream.len
	for malformed in [
		'Content-Length: 20000000\r\n\r\n',
		'Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}',
		'Content-Length: -4\r\n\r\n',
		'x'.repeat(1025),
	] {
		if _, _ := parse_message(malformed) { panic('Accepted malformed debugger framing') }
	}
}

fn test_address_translation_and_overflow_are_explicit() {
	assert resolve_address('+0x40', u64(0x1000), none) or { panic(err) } == 0x1040
	assert resolve_address('@0x4010', u64(0x1000), u64(0x4000)) or { panic(err) } == 0x1010
	assert static_address(0x1010, 0x1000, 0x4000) or { panic(err) } == 0x4010
	assert resolve_address('0x42', none, none) or { panic(err) } == 0x42
	if _ := resolve_address('@0x100', u64(0x1000), none) {
		panic('Missing static base was accepted')
	}
	if _ := resolve_address('+1', ~u64(0), none) { panic('Overflow was accepted') }
	if _ := resolve_address('@0x100', u64(0x1000), u64(0x1000)) {
		panic('Negative module offset was accepted')
	}
	if _ := static_address(1, 2, 0) { panic('Address below image base was accepted') }
	matching := Snapshot{ frame_id: 1, image_module: module_identity(json2.Any('main')), frames: [StackFrame{ id: 1, module_id: json2.Any('main'), instruction_pointer: '0x1010' }] }
	assert matching.mapped_pc(0x1000, 0x4000) or { panic(err) } == 0x4010
	foreign := Snapshot{ frame_id: 1, image_module: module_identity(json2.Any('main')), frames: [StackFrame{ id: 1, module_id: json2.Any('libc'), instruction_pointer: '0x1010' }] }
	if _ := foreign.mapped_pc(0x1000, 0x4000) {
		panic('Foreign module PC was correlated to the opened image')
	}
}

fn test_capabilities_start_modes_and_memory_reply_validation() {
	cap := json2.decode[WireMessage]('{"type":"response","success":true,"body":{"supportsInstructionBreakpoints":true,"supportsSteppingGranularity":true}}') or { panic(err) }
	assert cap.body.instruction_breakpoints && cap.body.stepping_granularity && !cap.body.data_breakpoints
	attach := start_arguments(&StartOptions{ path: '/program', mode: .attach, pid: 17 })
	assert attach['pid']!.i64() == 17 && 'gdb-remote-port' !in attach
	remote := start_arguments(&StartOptions{ path: '/program', mode: .remote, remote_host: 'host', remote_port: 1234 })
	assert remote['gdb-remote-host']!.str() == 'host' && remote['gdb-remote-port']!.int() == 1234 && 'pid' !in remote
	request := Command{ address: 0x1000, count: 4 }
	valid := WireMessage{
		success: true
		body:    WireBody{
			address: '0x1000'
			data:    base64.encode([
				u8(1),
				2,
			])
		}
	}
	result := memory_reply(&valid, &request) or { panic(err) }
	assert result.bytes == [u8(1), 2] && result.complete
	bad := WireMessage{ success: true, body: WireBody{ address: '0x1000', data: '!!!!' } }
	if _ := memory_reply(&bad, &request) { panic('Invalid base64 was accepted') }
}

fn test_stack_frame_protocol_fields_and_snapshot_clone_preserve_addresses() {
	message := json2.decode[WireMessage]('{"type":"response","success":true,"body":{"stackFrames":[{"id":117,"name":"main","line":4,"instructionPointerReference":"0x5010","moduleId":"program"}]}}') or { panic(err) }
	assert message.body.frames[0].instruction_pointer == '0x5010'
	snapshot := Snapshot{ frames: message.body.frames.clone() }
	copy := snapshot.clone()
	assert copy.frames[0].instruction_pointer == '0x5010'
	assert snapshot.frames[0].instruction_pointer == '0x5010'
	mut pending := map[int]string{}
	pending[1] = json2.encode(message)
	if encoded := pending[1] {
		taken := json2.decode[WireMessage](encoded) or { panic(err) }
		pending.delete(1)
		assert taken.body.frames[0].instruction_pointer == '0x5010'
	} else {
		panic('Missing pending response')
	}
}
