module main

import os
import strconv
import ui2

enum DebugMemoryPhase {
	idle
	starting
	running
	stopped
	ending
}

enum DebugMemoryAction {
	read
	resume
	pause
}

struct DebugMemoryCommand {
	action  DebugMemoryAction
	address u64
	count   int
}

struct DebugMemoryUpdate {
	phase      ?DebugMemoryPhase
	image_base ?u64
	complete   bool
	ended      bool
	address    u64
	bytes      []u8
	note       string
}

struct DebugMemoryView {
mut:
	phase      DebugMemoryPhase
	image_base ?u64
	address    string = '+0x0'
	length     string = '256'
	note       string
	reading    bool
	start      u64
	bytes      []u8
	changes    []bool
	commands   chan DebugMemoryCommand
	updates    chan DebugMemoryUpdate
	cancel     chan bool
	worker     thread
}

fn (view &DebugMemoryView) read_request() !DebugMemoryCommand {
	text := view.address.trim_space()
	mut address := parse_memory_address(text.trim_string_left('+')) or {
		return error('Enter a runtime address or an image offset starting with +.')
	}
	if text.starts_with('+') {
		base := view.image_base or { return error('The debugger has yet to report the image base. Enter a runtime address.') }
		if address > ~u64(0) - base {
			return error('The image offset overflows the runtime address.')
		}
		address += base
	}
	count := strconv.atoi(view.length.trim_space()) or { return error('Enter a byte count from 1 to ${memory_page_size}.') }
	if count < 1 || count > memory_page_size {
		return error('Enter a byte count from 1 to ${memory_page_size}.')
	}
	if u64(count) > ~u64(0) - address {
		return error('The requested range overflows the runtime address.')
	}
	return DebugMemoryCommand{ address: address, count: count }
}

fn (mut view DebugMemoryView) apply(update &DebugMemoryUpdate) {
	if view.phase == .ending && !update.ended { return }
	if phase := update.phase { view.phase = phase }
	if base := update.image_base { view.image_base = base }
	if update.complete { view.reading = false }
	if update.note != '' { view.note = update.note }
	if update.bytes.len > 0 {
		mut changes := []bool{len: update.bytes.len}
		if view.start == update.address {
			for i, byte in update.bytes {
				changes[i] = i < view.bytes.len && byte != view.bytes[i]
			}
		}
		view.start = update.address
		view.bytes = update.bytes
		view.changes = changes
	}
	if update.ended {
		view.worker.wait()
		view.phase = .idle
		view.reading = false
		view.image_base = none
	}
}

fn (mut view DebugMemoryView) collect() {
	if view.phase == .idle { return }
	mut update := DebugMemoryUpdate{}
	for view.updates.try_pop(mut update) == .success { view.apply(&update) }
}

fn (mut view DebugMemoryView) launch(path string) {
	if view.phase != .idle || !os.is_executable(path) { return }
	view.phase = .starting
	view.note = 'Launching under LLDB…'
	view.image_base = none
	view.bytes = []
	view.changes = []
	view.commands = chan DebugMemoryCommand{cap: 1}
	view.updates = chan DebugMemoryUpdate{cap: 16}
	view.cancel = chan bool{}
	view.worker = spawn debug_memory_worker(path, view.commands, view.updates, view.cancel)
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

fn (mut view DebugMemoryView) enqueue(command DebugMemoryCommand, note string) {
	if view.reading { return }
	if view.commands.try_push(command) == .success {
		view.reading = true
		view.note = note
	}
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
		'debug-memory-address' { view.address = ui2.text(event) }
		'debug-memory-length' { view.length = ui2.text(event) }
		'debug-memory-launch' { view.launch(app.path) }
		'debug-memory-end' { view.end() }
		'debug-memory-continue' {
			if view.phase == .stopped {
				view.enqueue(DebugMemoryCommand{ action: .resume }, 'Continuing…')
			}
		}
		'debug-memory-pause' {
			if view.phase == .running {
				view.enqueue(DebugMemoryCommand{ action: .pause }, 'Pausing…')
			}
		}
		'debug-memory-read' {
			if view.phase == .stopped {
				command := view.read_request() or {
					view.note = err.msg()
					return true
				}
				view.enqueue(command, 'Reading process memory…')
			}
		}
		else { return false }
	}
	return true
}
