module debugger

import encoding.base64
import json2
import os
import time

fn test_protocol_handles_fragmented_utf8_multiple_messages_and_bad_headers() {
	first := '{"type":"event","event":"stopped","body":{"threadId":42,"description":"Stopped · signal"}}'
	second := '{"type":"response","request_seq":7,"success":true,"command":"readMemory"}'
	header := 'Content-Length: ${first.len}\r\n\r\n'
	mut stream := header + first[..17]
	partial, missing := parse_message(stream) or { panic(err) }
	assert partial.kind == '' && missing == 0
	stream += first[17..] + 'Content-Length: ${second.len}\r\n\r\n' + second
	event, consumed := parse_message(stream) or { panic(err) }
	assert event.body.thread == 42 && event.body.description == 'Stopped · signal'
	response, remainder := parse_message(stream[consumed..]) or { panic(err) }
	assert response.request_seq == 7 && consumed + remainder == stream.len
	for bad in ['Content-Length: 20000000\r\n\r\n', 'Content-Length: -1\r\n\r\n',
		'Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}', 'X: 2\r\n\r\n{}'] {
		if _, _ := parse_message(bad) { panic('Invalid framing was accepted') }
	}
}

fn test_attach_and_remote_detach_without_terminating_target() {
	launch := Config{ program: '/tmp/a', args: ['a b', '$(literal)'] }
	command, args := launch.request() or { panic(err) }
	assert command == 'launch'
	assert json2.encode(args['args'] or { panic('missing args') }) == '["a b","$(literal)"]'
	assert (launch.disconnect_arguments()['terminateDebuggee'] or { panic('missing terminateDebuggee') }).bool()
	attach := Config{ program: '/tmp/a', mode: .attach, pid: 123 }
	attach_command, attach_args := attach.request() or { panic(err) }
	assert attach_command == 'attach' && (attach_args['pid'] or { panic('missing pid') }).i64() == 123
	assert !(attach.disconnect_arguments()['terminateDebuggee'] or { panic('missing terminateDebuggee') }).bool()
	remote := Config{ program: '/tmp/a', mode: .remote, host: 'example.test', port: 1234 }
	remote_command, remote_args := remote.request() or { panic(err) }
	assert remote_command == 'attach'
	assert 'attachCommands' !in remote_args
	assert (remote_args['gdb-remote-hostname'] or { panic('missing hostname') }).str() == 'example.test'
	assert (remote_args['gdb-remote-port'] or { panic('missing port') }).int() == 1234
	assert !(remote.disconnect_arguments()['terminateDebuggee'] or { panic('missing terminateDebuggee') }).bool()
	invalid := Config{ program: '/tmp/a', mode: .attach, pid: 0 }
	if _, _ := invalid.request() { panic('PID zero was accepted') }
}

fn test_address_correlation_supports_downward_rebasing_and_rejects_overflow() {
	mapping := AddressMap{ static_base: 0x100000000, runtime_base: 0x400000, length: 0x1000 }
	assert mapping.to_runtime(0x100000123) or { panic(err) } == 0x400123
	assert mapping.to_static(0x400123) or { panic(err) } == 0x100000123
	assert resolve_address('image:0x100000123', none, mapping) or { panic(err) } == 0x400123
	assert resolve_address('+0x123', u64(0x400000), none) or { panic(err) } == 0x400123
	if _ := mapping.to_runtime(0x100001000) { panic('Exclusive end was accepted') }
	if _ := mapping.to_static(0x3fffff) { panic('Address below mapping was accepted') }
	if _ := resolve_address('+0x20', ~u64(0) - 10, none) { panic('Overflow was accepted') }
	if _ := resolve_address('+0x10', none, none) { panic('Offset without base was accepted') }
	if _ := resolve_address('image:0x10', none, none) {
		panic('Static address without mapping was accepted')
	}
}

fn test_breakpoint_request_uses_exact_hex_addresses_and_memory_requires_canonical_reply() {
	args := instruction_breakpoint_arguments([u64(0x123456789abcdef0)]) or { panic(err) }
	assert json2.encode(args).contains('0x123456789abcdef0')
	if _ := instruction_breakpoint_arguments([u64(1), 1]) { panic('Duplicate breakpoint accepted') }
	command := Command{ address: 0x1234, count: 3 }
	reply := Message{
		success: true
		body:    Body{
			address: '0x1234'
			data:    base64.encode([
				u8(1),
				2,
				3,
			])
		}
	}
	result := memory_reply(&reply, &command) or { panic(err) }
	assert result.bytes == [u8(1), 2, 3]
	bad := Message{ success: true, body: Body{ address: '0x1235', data: 'AQID' } }
	if _ := memory_reply(&bad, &command) { panic('Read from wrong address accepted') }
	invalid := Message{ success: true, body: Body{ address: '0x1234', data: '!AQID' } }
	if _ := memory_reply(&invalid, &command) { panic('Malformed base64 accepted') }
}

fn test_trace_is_bounded_preserves_read_memory_and_verifies_binary() {
	dir := os.join_path(os.temp_dir(), 'decomp-trace-test-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	binary := os.join_path(dir, 'image')
	path := os.join_path(dir, 'trace.json')
	os.write_file(binary, 'image-one') or { panic(err) }
	mut trace := new_trace(binary, none) or { panic(err) }
	for stop in 1 .. snapshot_limit + 2 {
		trace.record(&Snapshot{ stop_id: u64(stop), reason: 'breakpoint' }) or { panic(err) }
	}
	assert trace.snapshots.len == snapshot_limit && trace.dropped == 1
	assert trace.snapshots[0].stop_id == 2
	trace.record_memory(u64(snapshot_limit + 1), &Memory{
		address: 0x123456789abcdef0
		bytes:   [
			u8(7),
			8,
		]
	}) or { panic(err) }
	trace.record(&Snapshot{ stop_id: u64(snapshot_limit + 1), reason: 'selected another frame' }) or { panic(err) }
	assert trace.snapshots.last().memory[0].bytes == [u8(7), 8]
	if _ := trace.record_memory(3, &Memory{ address: 0x100, bytes: [u8(9)] }) {
		panic('Stale memory was attached to another stop')
	}
	trace.save(path) or { panic(err) }
	loaded := load_trace(path, binary) or { panic(err) }
	assert loaded.snapshots.last().memory[0].address == 0x123456789abcdef0
	assert loaded.snapshots.len == snapshot_limit && loaded.snapshots.last().memory[0].bytes == [
		u8(7),
		8,
	]
	trace.invalidate_memory(u64(snapshot_limit + 1))
	assert trace.snapshots.last().memory.len == 0
	os.write_file(binary, 'image-two') or { panic(err) }
	if _ := load_trace(path, binary) { panic('A trace for a different image was accepted') }
}
