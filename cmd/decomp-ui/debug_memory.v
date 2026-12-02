module main

import debugger
import json2
import os
import strconv
import ui2

struct DebugMemoryView {
mut:
	phase                debugger.Phase
	capabilities         debugger.Capabilities
	image_base           ?u64
	mapping              ?debugger.AddressMap
	address              string = '+0x0'
	length               string = '256'
	pid                  string
	host                 string = 'localhost'
	port                 string = '1234'
	args                 string = '[]'
	static_base          string
	runtime_base         string
	map_length           string
	breakpoint_addresses string
	watch_expression     string
	watch_access         string = 'write'
	thread_id            string
	frame_id             string
	reference            string
	expression           string
	variable_name        string
	variable_value       string
	write_hex            string
	trace_path           string
	tab                  string = 'memory'
	note                 string
	result               string
	reading              bool
	request_id           u64
	memory_epoch         u64
	start                u64
	bytes                []u8
	changes              []bool
	breakpoints          []debugger.Breakpoint
	watchpoints          []debugger.Breakpoint
	live                 debugger.Snapshot
	trace                debugger.Trace
	history              int = -1
	commands             chan debugger.Command
	updates              chan debugger.Update
	cancel               chan bool
	worker               thread
}

fn (view &DebugMemoryView) live_stopped() bool {
	return view.phase == .stopped && !view.reading && view.history < 0 && view.live.stop_id > 0
}

fn (view &DebugMemoryView) read_request() !debugger.Command {
	address := debugger.resolve_address(view.address, view.image_base, view.mapping)!
	count := strconv.atoi(view.length.trim_space()) or { return error('Enter a byte count from 1 to ${debugger.memory_limit}.') }
	if count < 1 || count > debugger.memory_limit || u64(count) > ~u64(0) - address {
		return error('Enter a valid memory range of at most ${debugger.memory_limit} bytes.')
	}
	return debugger.Command{ stop_id: view.live.stop_id, address: address, count: count }
}

fn (mut view DebugMemoryView) apply(update &debugger.Update) {
	if view.phase == .ending && !update.ended { return }
	if phase := update.phase { view.phase = phase }
	if capabilities := update.capabilities { view.capabilities = capabilities }
	if base := update.image_base {
		changed := if previous := view.image_base { previous != base } else { true }
		if view.mapping == none && changed {
			view.image_base = base
			view.runtime_base = '0x${base:x}'
		}
	}
	if update.complete || (view.request_id > 0 && update.completed_id >= view.request_id) {
		view.reading = false
		if view.note == 'Waiting for LLDB…' { view.note = 'Request completed.' }
	}
	if update.note != '' { view.note = update.note }
	if update.result != '' { view.result = update.result }
	if update.breakpoints_changed { view.breakpoints = update.breakpoints }
	if update.watchpoints_changed { view.watchpoints = update.watchpoints }
	if update.invalidate_memory || update.memory_epoch > view.memory_epoch {
		view.bytes = []
		view.changes = []
		view.reference = ''
		view.memory_epoch = update.memory_epoch
		view.trace.invalidate_memory(update.stop_id)
	}
	if update.current_stop_id > view.live.stop_id {
		// A bounded worker queue can omit intermediate snapshots. A refresh
		// must still carry the latest stop token instead of becoming stuck.
		view.live = debugger.Snapshot{ stop_id: update.current_stop_id }
		view.reference = ''
		view.result = ''
	}
	if snapshot := update.snapshot {
		selected_stop := if view.history >= 0 && view.history < view.trace.snapshots.len {
			view.trace.snapshots[view.history].stop_id
		} else {
			u64(0)
		}
		if snapshot.stop_id != view.live.stop_id {
			view.reference = ''
			view.result = ''
		}
		view.live = snapshot
		view.thread_id = snapshot.thread_id.str()
		view.frame_id = snapshot.frame_id.str()
		view.trace.record(&snapshot) or { view.note = err.msg() }
		if selected_stop > 0 {
			view.history = -1
			for index, stored in view.trace.snapshots {
				if stored.stop_id == selected_stop {
					view.history = index
					break
				}
			}
			if view.history < 0 && view.trace.snapshots.len > 0 {
				view.history = 0
				view.note = 'The viewed stop was evicted; showing the oldest retained stop.'
			}
		}
	}
	if update.variables_reference > 0 {
		view.reference = update.variables_reference.str()
		if update.variables.len > 0 { view.result = debug_variable_text(update.variables) }
	}
	if update.bytes.len > 0 {
		mut changes := []bool{len: update.bytes.len}
		if view.start == update.address {
			for i, byte in update.bytes { changes[i] = i < view.bytes.len && byte != view.bytes[i] }
		}
		view.start = update.address
		view.bytes = update.bytes
		view.changes = changes
		if view.trace.binary_sha256 != '' {
			view.trace.record_memory(view.live.stop_id, &debugger.Memory{ address: update.address, bytes: update.bytes }) or { view.note = err.msg() }
		}
	}
	if update.ended {
		view.worker.wait()
		view.phase = .idle
		view.reading = false
	}
}

fn (mut view DebugMemoryView) collect() {
	if view.phase == .idle { return }
	mut update := debugger.Update{}
	for view.updates.try_pop(mut update) == .success { view.apply(&update) }
}

fn (mut view DebugMemoryView) launch(path string) {
	view.start_session(path, .launch) or { view.note = err.msg() }
}

fn (mut view DebugMemoryView) start_session(path string, mode debugger.TargetMode) ! {
	if view.phase != .idle { return error('End the current debug session first.') }
	if !os.is_file(path) || (mode == .launch && !os.is_executable(path)) {
		return error('Choose an executable image first.')
	}
	args := json2.decode[[]string](view.args, strict: true) or { return error('Program arguments must be a JSON string array, for example ["--help"].') }
	config := debugger.Config{
		program: os.real_path(path)
		mode:    mode
		pid:     if mode == .attach { strconv.parse_int(view.pid, 10, 64)! } else { i64(0) }
		host:    view.host.trim_space()
		port:    if mode == .remote { strconv.atoi(view.port)! } else { 0 }
		args:    args
	}
	config.validate()!
	view.trace = debugger.new_trace(path, none)!
	view.phase = .starting
	view.note = match mode {
		.launch { 'Launching under LLDB…' }
		.attach { 'Attaching with LLDB…' }
		.remote { 'Connecting to the remote debug server…' }
	}
	view.image_base = none
	view.mapping = none
	view.runtime_base = ''
	view.live = debugger.Snapshot{}
	view.capabilities = debugger.Capabilities{}
	view.history = -1
	view.bytes = []
	view.changes = []
	view.breakpoints = []
	view.watchpoints = []
	view.result = ''
	view.reading = false
	view.request_id = 0
	view.memory_epoch = 0
	if view.trace_path == '' { view.trace_path = path + '.dtrace.json' }
	view.commands = chan debugger.Command{cap: 1}
	view.updates = chan debugger.Update{cap: 64}
	view.cancel = chan bool{}
	view.worker = spawn debugger.worker(config, view.commands, view.updates, view.cancel, ui2.request_refresh)
}

fn (mut view DebugMemoryView) end() {
	if view.phase in [.idle, .ending] { return }
	view.phase = .ending
	view.note = 'Ending debug session…'
	view.cancel.close()
}

fn (mut view DebugMemoryView) close() {
	if view.phase == .idle { return }
	view.end()
	view.worker.wait()
	view.phase = .idle
}

fn (mut view DebugMemoryView) enqueue(command debugger.Command, note string) {
	if view.reading || view.history >= 0 { return }
	next_id := view.request_id + 1
	if view.commands.try_push(debugger.Command{ ...command, request_id: next_id }) == .success {
		view.request_id = next_id
		view.reading = true
		view.note = note
	}
}

fn (view &DebugMemoryView) snapshot() debugger.Snapshot {
	if view.history >= 0 && view.history < view.trace.snapshots.len {
		return view.trace.snapshots[view.history]
	}
	return view.live
}

fn (mut view DebugMemoryView) set_mapping() ! {
	mapping := debugger.AddressMap{
		static_base:  debugger.parse_address(view.static_base)!
		runtime_base: debugger.parse_address(view.runtime_base)!
		length:       debugger.parse_address(view.map_length)!
	}
	if mapping.length == 0 || mapping.length - 1 > ~u64(0) - mapping.static_base || mapping.length - 1 > ~u64(0) - mapping.runtime_base {
		return error('Enter a nonempty image mapping that does not overflow.')
	}
	view.mapping = mapping
	view.image_base = mapping.runtime_base
	view.trace = debugger.Trace{ ...view.trace, mapping: mapping }
	view.note = 'Image mapping applied. Use image:0xVA for static addresses.'
}
