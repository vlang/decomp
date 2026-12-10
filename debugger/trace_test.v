// SPDX-License-Identifier: MIT
module debugger

import os
import rand

fn test_trace_roundtrip_identity_bounds_and_atomic_failure() {
	dir := os.join_path(os.temp_dir(), 'decomp-trace-${rand.uuid_v4()}')
	os.mkdir_all(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	binary := os.join_path(dir, 'program')
	path := os.join_path(dir, 'capture.json')
	os.write_file(binary, 'the analyzed executable bytes') or { panic(err) }
	mut trace := new_trace(binary) or { panic(err) }
	trace.append(TraceRecord{
		snapshot:     Snapshot{ thread_id: 17, reason: 'breakpoint', frames: [StackFrame{ id: 1, instruction_pointer: '0x5010' }] }
		runtime_base: u64(0x5000)
		static_base:  u64(0x4000)
		address:      0x5010
		bytes:        [u8(0), 1, 255]
	}) or { panic(err) }
	save_trace(path, &trace) or { panic(err) }
	loaded := load_trace(path, binary) or { panic(err) }
	assert loaded.records.len == 1 && loaded.records[0].bytes == [u8(0), 1, 255]
	assert loaded.records[0].snapshot.thread_id == 17
	assert loaded.records[0].runtime_base or { panic('Missing image base') } == 0x5000
	relocated := os.join_path(dir, 'relocated-program')
	os.cp(binary, relocated) or { panic(err) }
	imported := load_trace(path, relocated) or { panic(err) }
	assert imported.binary == os.real_path(relocated)
	if _ := save_trace(relocated, &imported) {
		panic('Imported trace overwrote the relocated executable')
	}
	assert os.read_file(relocated) or { panic(err) } == 'the analyzed executable bytes'
	if _ := save_trace(binary, &trace) { panic('Trace overwrote its executable') }
	assert os.read_file(binary) or { panic(err) } == 'the analyzed executable bytes'
	os.write_file(binary, 'a different executable') or { panic(err) }
	if _ := load_trace(path, binary) { panic('Mismatched binary fingerprint accepted') }
	for i in 0 .. trace_record_limit + 4 {
		trace.append(TraceRecord{ snapshot: Snapshot{ thread_id: i64(i) } }) or { panic(err) }
	}
	assert trace.records.len == trace_record_limit
	assert trace.records[0].snapshot.thread_id == 4
	oversized := Trace{ ...trace, records: []TraceRecord{len: trace_record_limit + 1} }
	if _ := save_trace(path, &oversized) { panic('Oversized trace accepted') }
	// A failed save leaves the previous complete JSON intact.
	assert os.read_file(path) or { panic(err) }.contains('breakpoint')
}
