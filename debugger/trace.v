// SPDX-License-Identifier: MIT
module debugger

import crypto.sha256
import json2
import os
import time

pub const trace_bytes_limit = 32 * 1024 * 1024
pub const snapshot_bytes_limit = 256 * 1024

pub struct Trace {
pub:
	version       int = 1
	program       string
	binary_sha256 string
	mapping       ?AddressMap
pub mut:
	snapshots []Snapshot
	dropped   u64
}

pub fn fingerprint(path string) !string {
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

pub fn new_trace(program string, mapping ?AddressMap) !Trace {
	return Trace{ program: program, binary_sha256: fingerprint(program)!, mapping: mapping }
}

fn validate_snapshot(snapshot &Snapshot) ! {
	if snapshot.stop_id == 0 || snapshot.threads.len > item_limit || snapshot.frames.len > 64 || snapshot.groups.len > 144 || snapshot.memory.len > 16 {
		return error('Invalid or oversized debugger snapshot.')
	}
	for group in snapshot.groups {
		if group.variables.len > item_limit {
			return error('Too many variables in the debugger snapshot.')
		}
	}
	for memory in snapshot.memory {
		if memory.bytes.len > memory_limit || u64(memory.bytes.len) > ~u64(0) - memory.address {
			return error('Invalid memory range in the debugger snapshot.')
		}
	}
	if json2.encode(snapshot).len > snapshot_bytes_limit {
		return error('Debugger snapshot exceeds 256 KiB.')
	}
}

// Each stop is one historical state. Refreshing or selecting another thread
// updates that stop, retaining its explicitly read memory without duplicating
// the stop history. The oldest stop is evicted at a fixed bound.
pub fn (mut trace Trace) record(snapshot &Snapshot) ! {
	validate_snapshot(snapshot)!
	if trace.snapshots.len > 0 && trace.snapshots.last().stop_id == snapshot.stop_id {
		memory := trace.snapshots[trace.snapshots.len - 1].memory.clone()
		owned_snapshot := snapshot.clone()
		combined := Snapshot{ ...owned_snapshot, memory: memory }
		validate_snapshot(&combined)!
		trace.snapshots[trace.snapshots.len - 1] = combined
		return
	}
	if trace.snapshots.len > 0 && trace.snapshots.last().stop_id >= snapshot.stop_id {
		return error('Debugger stop numbers must increase.')
	}
	if trace.snapshots.len == snapshot_limit {
		trace.snapshots.delete(0)
		trace.dropped++
	}
	trace.snapshots << snapshot.clone()
}

pub fn (mut trace Trace) record_memory(stop_id u64, memory &Memory) ! {
	if trace.snapshots.len == 0 || trace.snapshots.last().stop_id != stop_id {
		return error('The memory read does not belong to the current stop.')
	}
	last := trace.snapshots[trace.snapshots.len - 1].clone()
	mut ranges := last.memory.clone()
	mut replaced := false
	for i, range in ranges {
		if range.address == memory.address {
			ranges[i] = Memory{ address: memory.address, bytes: memory.bytes.clone() }
			replaced = true
			break
		}
	}
	if !replaced {
		if ranges.len == 16 { ranges.delete(0) }
		ranges << Memory{ address: memory.address, bytes: memory.bytes.clone() }
	}
	updated := Snapshot{ ...last, memory: ranges }
	validate_snapshot(&updated)!
	trace.snapshots[trace.snapshots.len - 1] = updated
}

pub fn (mut trace Trace) invalidate_memory(stop_id u64) {
	if trace.snapshots.len == 0 || trace.snapshots.last().stop_id != stop_id { return }
	last := trace.snapshots[trace.snapshots.len - 1].clone()
	trace.snapshots[trace.snapshots.len - 1] = Snapshot{ ...last, memory: [] }
}

pub fn (trace &Trace) validate() ! {
	if trace.version != 1 { return error('Unsupported debugger trace version.') }
	if trace.binary_sha256.len != 64 || trace.binary_sha256.bytes().any(!it.is_hex_digit()) {
		return error('Invalid debugger trace image fingerprint.')
	}
	if trace.snapshots.len > snapshot_limit { return error('Too many debugger snapshots.') }
	mut previous := u64(0)
	for snapshot in trace.snapshots {
		validate_snapshot(&snapshot)!
		if snapshot.stop_id <= previous { return error('Debugger stop numbers must increase.') }
		previous = snapshot.stop_id
	}
	if mapping := trace.mapping {
		if mapping.length == 0 || mapping.length - 1 > ~u64(0) - mapping.static_base || mapping.length - 1 > ~u64(0) - mapping.runtime_base {
			return error('Invalid debugger trace image mapping.')
		}
	}
}

pub fn (trace &Trace) save(path string) ! {
	trace.validate()!
	text := json2.encode(trace)
	if text.len > trace_bytes_limit { return error('Debugger trace exceeds 32 MiB.') }
	if os.is_link(path) || (os.exists(path) && !os.is_file(path)) {
		return error('Choose a regular trace file.')
	}
	directory := os.join_path(os.dir(path), '.decomp-trace-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(directory, mode: 0o700)!
	defer { os.rmdir_all(directory) or {} }
	staged := os.join_path(directory, 'trace.json')
	os.write_file(staged, text)!
	$if !windows {
		os.chmod(staged, 0o600)!
	}
	os.rename(staged, path)!
}

pub fn load_trace(path string, program string) !Trace {
	mut file := os.open(path)!
	defer { file.close() }
	bytes := file.read_bytes(trace_bytes_limit + 1)
	if bytes.len > trace_bytes_limit { return error('Debugger trace exceeds 32 MiB.') }
	trace := json2.decode[Trace](bytes.bytestr(), strict: true)!
	trace.validate()!
	if trace.binary_sha256 != fingerprint(program)! {
		return error('The debugger trace belongs to a different executable image.')
	}
	return trace
}
