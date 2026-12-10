// SPDX-License-Identifier: MIT
module debugger

import crypto.sha256
import json2
import os
import rand

const trace_byte_limit = 64 * 1024 * 1024

// These are explicit stopped-state captures, not reverse execution or a record
// of every instruction. Only bytes actually read by the analyst are retained.
pub struct TraceRecord {
pub:
	snapshot     Snapshot
	runtime_base ?u64
	static_base  ?u64
	address      u64
	bytes        []u8
	stop_points  []StopPoint
	capabilities Capabilities
}

pub struct Trace {
pub:
	version       int = 1
	binary        string
	binary_sha256 string
pub mut:
	records []TraceRecord
mut:
	record_sizes   []int @[skip]
	retained_bytes int   @[skip]
}

fn binary_hash(path string) !string {
	mut file := os.open(path)!
	defer { file.close() }
	mut digest := sha256.new()
	mut buffer := []u8{len: 65536}
	for {
		count := file.read(mut buffer) or {
			if err is os.Eof { break }
			return err
		}
		if count == 0 { break }
		digest.write(buffer[..count])!
	}
	return digest.sum([]).hex()
}

pub fn new_trace(binary string) !Trace {
	return Trace{ binary: os.real_path(binary), binary_sha256: binary_hash(binary)! }
}

pub fn (mut trace Trace) append(record TraceRecord) !int {
	size := json2.encode(record).len
	if size > trace_byte_limit / 2 {
		return error('A single stopped-state capture exceeds 32 MiB.')
	}
	// Reserve room for the JSON envelope and cap resident captures as well as
	// the saved file. Restore size accounting for a caller-provided trace.
	if trace.record_sizes.len != trace.records.len {
		trace.record_sizes = []
		trace.retained_bytes = 0
		for item in trace.records {
			item_size := json2.encode(item).len
			trace.record_sizes << item_size
			trace.retained_bytes += item_size
		}
	}
	mut removed := 0
	for trace.records.len > 0 && (trace.records.len >= trace_record_limit || trace.retained_bytes + size > trace_byte_limit - 65536) {
		trace.retained_bytes -= trace.record_sizes[0]
		trace.record_sizes.delete(0)
		trace.records.delete(0)
		removed++
	}
	trace.records << record
	trace.record_sizes << size
	trace.retained_bytes += size
	return removed
}

fn (trace &Trace) validate() ! {
	if trace.version != 1 { return error('Unsupported debugger trace version ${trace.version}.') }
	if trace.binary_sha256.len != 64 || !trace.binary_sha256.bytes().all(it.is_hex_digit()) {
		return error('Invalid debugger trace binary fingerprint.')
	}
	if trace.records.len > trace_record_limit {
		return error('Debugger trace exceeds ${trace_record_limit} snapshots.')
	}
	for record in trace.records {
		if record.bytes.len > memory_limit {
			return error('Trace memory capture exceeds ${memory_limit} bytes.')
		}
		if record.bytes.len > 0 { validate_memory(record.address, record.bytes.len)! }
		if record.snapshot.threads.len > 256 || record.snapshot.frames.len > 128 || record.snapshot.groups.len > 32 {
			return error('Trace state exceeds the inspection limits.')
		}
		if record.stop_points.len > 288 {
			return error('Trace stop-point list exceeds the debugger limits.')
		}
		for group in record.snapshot.groups {
			if group.variables.len > 256 {
				return error('Trace variable group exceeds 256 values.')
			}
		}
	}
}

// A staged replacement preserves the previous trace if writing or renaming
// fails. It never silently truncates history to meet the on-disk size limit.
pub fn save_trace(path string, trace &Trace) ! {
	trace.validate()!
	if path == '' || os.is_link(path) || (os.exists(path) && !os.is_file(path)) {
		return error('Choose a regular file for the debugger trace.')
	}
	if os.real_path(path) == trace.binary {
		return error('The trace path cannot replace the executable.')
	}
	text := json2.encode(*trace)
	if text.len > trace_byte_limit {
		return error('Trace exceeds 64 MiB; start a new capture before saving.')
	}
	staged := '${path}.tmp-${rand.uuid_v4()}'
	defer { os.rm(staged) or {} }
	os.write_file(staged, text)!
	os.rename(staged, path)!
}

pub fn load_trace(path string, binary string) !Trace {
	if !os.is_file(path) || os.file_size(path) > trace_byte_limit {
		return error('Expected a debugger trace file of at most 64 MiB.')
	}
	mut file := os.open(path)!
	defer { file.close() }
	// Bound the read as well as checking the pre-open size, including if another
	// process replaces or grows the file while it is being inspected.
	data := file.read_bytes(trace_byte_limit + 1)
	if data.len > trace_byte_limit { return error('Debugger trace exceeds 64 MiB.') }
	trace := json2.decode[Trace](data.bytestr())!
	trace.validate()!
	if trace.binary_sha256 != binary_hash(binary)! {
		return error('This trace was captured from a different executable image.')
	}
	// Rebind the write guard to the actual image opened by this frontend. A
	// matching executable may have moved since the capture was created.
	return Trace{ ...trace, binary: os.real_path(binary) }
}
