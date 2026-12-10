module main

import debugger
import os
import strconv
import ui

struct DebugMemoryView {
mut:
	phase         debugger.Phase
	mode          debugger.Mode
	pid           string
	host          string = 'localhost'
	port          string = '1234'
	module_path   string
	image_base    ?u64
	static_base   string
	address       string = '+0x0'
	length        string = '256'
	watch_length  string = '8'
	watch_access  string = 'write'
	thread_id     string
	frame_id      string
	reference     string
	capabilities  debugger.Capabilities
	stop_points   []debugger.StopPoint
	live          debugger.Snapshot
	trace         debugger.Trace
	trace_path    string
	history_index int    = -1
	tab           string = 'state'
	note          string
	reading       bool
	start         u64
	bytes         []u8
	changes       []bool
	commands      chan debugger.Command
	updates       chan debugger.Update
	cancel        chan bool
	worker        thread
}

fn (view &DebugMemoryView) preferred_base() ?u64 {
	if view.static_base.trim_space() == '' { return none }
	return parse_memory_address(view.static_base)
}

fn (view &DebugMemoryView) resolved_address() !u64 {
	if view.static_base.trim_space() != '' && view.preferred_base() == none {
		return error('Enter a valid preferred static image base.')
	}
	return debugger.resolve_address(view.address, view.image_base, view.preferred_base())
}

fn (view &DebugMemoryView) read_request() !debugger.Command {
	address := view.resolved_address()!
	count := strconv.atoi(view.length.trim_space()) or { return error('Enter a byte count from 1 to ${debugger.memory_limit}.') }
	if count < 1 || count > debugger.memory_limit {
		return error('Enter a byte count from 1 to ${debugger.memory_limit}.')
	}
	if u64(count - 1) > ~u64(0) - address {
		return error('The requested range overflows the runtime address.')
	}
	return debugger.Command{ address: address, count: count }
}

fn (mut view DebugMemoryView) remember(record debugger.TraceRecord) {
	removed := view.trace.append(record) or {
		view.note = 'Capture not retained: ${err.msg()}'
		return
	}
	if view.history_index >= 0 && removed > 0 {
		view.history_index = if view.history_index >= removed {
			view.history_index - removed
		} else {
			0
		}
	}
}

fn (mut view DebugMemoryView) apply(update &debugger.Update) {
	if view.phase == .ending && !update.ended { return }
	if phase := update.phase { view.phase = phase }
	if update.mapping_changed {
		view.image_base = update.image_base
		view.live = debugger.Snapshot{}
	} else if base := update.image_base {
		view.image_base = base
	}
	if caps := update.capabilities { view.capabilities = caps }
	if update.stops_changed { view.stop_points = update.stop_points.clone() }
	if update.complete { view.reading = false }
	if update.note != '' { view.note = update.note }
	if snapshot := update.snapshot {
		view.live = snapshot.clone()
		view.thread_id = snapshot.thread_id.str()
		view.frame_id = snapshot.frame_id.str()
		view.remember(debugger.TraceRecord{
			snapshot:     snapshot.clone()
			runtime_base: view.image_base
			static_base:  view.preferred_base()
			stop_points:  view.stop_points.clone()
			capabilities: view.capabilities
		})
	}
	if update.bytes.len > 0 {
		mut changes := []bool{len: update.bytes.len}
		if view.start == update.address {
			for i, byte in update.bytes { changes[i] = i < view.bytes.len && byte != view.bytes[i] }
		}
		view.start = update.address
		view.bytes = update.bytes.clone()
		view.changes = changes
		memory_snapshot := update.memory_snapshot or { view.live.clone() }
		view.remember(debugger.TraceRecord{
			snapshot:     memory_snapshot
			runtime_base: view.image_base
			static_base:  view.preferred_base()
			address:      update.address
			bytes:        update.bytes.clone()
			stop_points:  view.stop_points.clone()
			capabilities: view.capabilities
		})
	}
	if update.ended {
		view.worker.wait()
		view.phase = .idle
		view.reading = false
	}
	if view.history_index >= view.trace.records.len {
		view.history_index = view.trace.records.len - 1
	}
}

fn (mut view DebugMemoryView) collect() {
	if view.phase == .idle { return }
	mut update := debugger.Update{}
	for view.updates.try_pop(mut update) == .success { view.apply(&update) }
}

fn (mut view DebugMemoryView) launch(path string) {
	if view.phase != .idle || !os.is_file(path) { return }
	pid := if view.mode == .attach {
		strconv.parse_int(view.pid.trim_space(), 10, 64) or {
			view.note = 'Enter a positive process ID.'
			return
		}
	} else {
		i64(0)
	}
	port := if view.mode == .remote {
		strconv.atoi(view.port.trim_space()) or {
			view.note = 'Enter a remote TCP port.'
			return
		}
	} else {
		0
	}
	options := debugger.StartOptions{ path: os.real_path(path), mode: view.mode, pid: pid, remote_host: view.host.trim_space(), remote_port: port, module_path: view.module_path.trim_space() }
	options.validate() or {
		view.note = err.msg()
		return
	}
	if view.mode == .launch && !os.is_executable(path) {
		view.note = 'The selected image is not executable on this host.'
		return
	}
	trace := debugger.new_trace(path) or {
		view.note = err.msg()
		return
	}
	view.phase = .starting
	view.note = if view.mode == .launch { 'Launching under LLDB…' } else { 'Attaching LLDB…' }
	view.image_base = none
	view.bytes = []
	view.changes = []
	view.stop_points = []
	view.capabilities = debugger.Capabilities{}
	view.live = debugger.Snapshot{}
	view.trace = trace
	view.history_index = -1
	if view.trace_path == '' { view.trace_path = '${path}.decomp.trace.json' }
	view.commands = chan debugger.Command{cap: 1}
	view.updates = chan debugger.Update{cap: 32}
	view.cancel = chan bool{}
	view.worker = spawn debug_memory_worker(options, view.commands, view.updates, view.cancel)
}

fn (mut view DebugMemoryView) end() {
	if view.phase in [.idle, .ending] { return }
	view.phase = .ending
	view.note = if view.mode == .launch {
		'Ending debug session…'
	} else {
		'Detaching from the process…'
	}
	view.cancel.close()
}

fn (mut view DebugMemoryView) close() {
	if view.phase == .idle { return }
	view.end()
	view.worker.wait()
	view.phase = .idle
}

fn (mut view DebugMemoryView) enqueue(command debugger.Command, note string) {
	if view.reading { return }
	if view.commands.try_push(command) == .success {
		view.reading = true
		view.note = note
		view.history_index = -1
	}
}

fn (view &DebugMemoryView) displayed_snapshot() debugger.Snapshot {
	if view.history_index >= 0 && view.history_index < view.trace.records.len {
		return view.trace.records[view.history_index].snapshot.clone()
	}
	return view.live.clone()
}

fn (mut app Workbench) open_debug_static_pc() {
	view := &app.debug_memory
	snapshot := view.displayed_snapshot()
	mut runtime_base := view.image_base
	mut static_base := view.preferred_base()
	if view.history_index >= 0 && view.history_index < view.trace.records.len {
		record := &view.trace.records[view.history_index]
		runtime_base = record.runtime_base
		static_base = record.static_base
	}
	loaded := runtime_base or {
		app.debug_memory.note = 'The loaded image base is unknown.'
		return
	}
	preferred := static_base or {
		app.debug_memory.note = 'Set the preferred static image base before following the PC.'
		return
	}
	address := snapshot.mapped_pc(loaded, preferred) or {
		app.debug_memory.note = err.msg()
		return
	}
	app.open_memory_at('0x${address:x}')
}

fn (mut app Workbench) handle_debug_memory_event(event string) bool {
	mut view := &app.debug_memory
	if event == 'workspace-debug-memory' {
		app.page = .debug_memory
		return true
	}
	if app.page != .debug_memory || !event.starts_with('debug-memory-') { return false }
	match event {
		'debug-memory-image' { return app.handle_memory_event('workspace-memory') }
		'debug-memory-address' { view.address = ui.text(event) }
		'debug-memory-length' { view.length = ui.text(event) }
		'debug-memory-static-base' { view.static_base = ui.text(event) }
		'debug-memory-pid' { view.pid = ui.text(event) }
		'debug-memory-host' { view.host = ui.text(event) }
		'debug-memory-port' { view.port = ui.text(event) }
		'debug-memory-module-path' { view.module_path = ui.text(event) }
		'debug-memory-thread' { view.thread_id = ui.text(event) }
		'debug-memory-frame' { view.frame_id = ui.text(event) }
		'debug-memory-reference' { view.reference = ui.text(event) }
		'debug-memory-watch-length' { view.watch_length = ui.text(event) }
		'debug-memory-trace-path' { view.trace_path = ui.text(event) }
		'debug-memory-mode-launch' {
			if view.phase == .idle { view.mode = .launch }
		}
		'debug-memory-mode-attach' {
			if view.phase == .idle { view.mode = .attach }
		}
		'debug-memory-mode-remote' {
			if view.phase == .idle { view.mode = .remote }
		}
		'debug-memory-launch' { view.launch(app.path) }
		'debug-memory-end' { view.end() }
		'debug-memory-continue' {
			if view.phase == .stopped {
				view.enqueue(debugger.Command{ action: .resume }, 'Continuing…')
			}
		}
		'debug-memory-pause' {
			if view.phase in [.running, .unknown] {
				view.enqueue(debugger.Command{ action: .pause }, 'Pausing…')
			}
		}
		'debug-memory-step-in', 'debug-memory-step-over', 'debug-memory-step-out' {
			if view.phase == .stopped {
				action := match event {
					'debug-memory-step-in' { debugger.Action.step_in }
					'debug-memory-step-over' { debugger.Action.step_over }
					else { debugger.Action.step_out }
				}
				view.enqueue(debugger.Command{ action: action }, 'Stepping…')
			}
		}
		'debug-memory-read' {
			if view.phase == .stopped {
				command := view.read_request() or {
					view.note = err.msg()
					return true
				}
				view.tab = 'memory'
				view.enqueue(command, 'Reading process memory…')
			}
		}
		'debug-memory-break', 'debug-memory-run-to', 'debug-memory-watch' {
			if view.phase == .stopped {
				address := view.resolved_address() or {
					view.note = err.msg()
					return true
				}
				action := match event {
					'debug-memory-break' { debugger.Action.breakpoint }
					'debug-memory-run-to' { debugger.Action.run_to }
					else { debugger.Action.watchpoint }
				}
				count := if action == .watchpoint {
					strconv.atoi(view.watch_length) or {
						view.note = 'Enter a watchpoint byte count.'
						return true
					}
				} else {
					0
				}
				view.enqueue(debugger.Command{ action: action, address: address, count: count, access: view.watch_access }, 'Updating debugger stops…')
			}
		}
		'debug-memory-watch-access' {
			view.watch_access = match view.watch_access {
				'write' { 'read' }
				'read' { 'readWrite' }
				else { 'write' }
			}
		}
		'debug-memory-clear-stops' {
			if view.phase == .stopped {
				view.enqueue(debugger.Command{ action: .clear_breakpoints }, 'Clearing debugger stops…')
			}
		}
		'debug-memory-inspect' {
			if view.phase == .stopped {
				selected_thread := strconv.parse_int(view.thread_id.trim_space(), 10, 64) or {
					view.note = 'Enter a thread ID from the state view.'
					return true
				}
				frame := if view.frame_id.trim_space() == '' {
					i64(-1)
				} else {
					strconv.parse_int(view.frame_id.trim_space(), 10, 64) or {
						view.note = 'Enter a frame ID from the state view.'
						return true
					}
				}
				view.enqueue(debugger.Command{ action: .inspect, thread_id: selected_thread, frame_id: frame }, 'Inspecting thread and frame…')
			}
		}
		'debug-memory-expand' {
			if view.phase == .stopped {
				reference := strconv.parse_int(view.reference.trim_space(), 10, 64) or {
					view.note = 'Enter a variables reference from the state view.'
					return true
				}
				view.enqueue(debugger.Command{ action: .variables, reference: reference }, 'Reading child variables…')
			}
		}
		'debug-memory-static-pc' { app.open_debug_static_pc() }
		'debug-memory-tab-state' {
			view.tab = 'state'
			view.history_index = -1
		}
		'debug-memory-tab-memory' {
			view.tab = 'memory'
			view.history_index = -1
		}
		'debug-memory-tab-history' { view.tab = 'history' }
		'debug-memory-history-prev' {
			if view.trace.records.len > 0 {
				view.history_index = if view.history_index < 0 {
					view.trace.records.len - 1
				} else if view.history_index > 0 {
					view.history_index - 1
				} else {
					0
				}
			}
		}
		'debug-memory-history-next' {
			if view.history_index >= 0 && view.history_index + 1 < view.trace.records.len {
				view.history_index++
			}
		}
		'debug-memory-history-live' { view.history_index = -1 }
		'debug-memory-trace-save' {
			debugger.save_trace(view.trace_path.trim_space(), &view.trace) or {
				view.note = err.msg()
				return true
			}
			view.note = 'Saved ${view.trace.records.len} stopped-state captures.'
		}
		'debug-memory-trace-load' {
			if view.phase == .idle {
				trace := debugger.load_trace(view.trace_path.trim_space(), app.path) or {
					view.note = err.msg()
					return true
				}
				view.trace = trace
				view.history_index = view.trace.records.len - 1
				view.tab = 'history'
				view.note = 'Loaded ${view.trace.records.len} stopped-state captures; executable fingerprint verified.'
			}
		}
		else { return false }
	}
	return true
}
