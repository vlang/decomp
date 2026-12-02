module main

import debugger
import encoding.hex
import strconv
import ui2

fn (view &DebugMemoryView) command_for(event string) !debugger.Command {
	base := debugger.Command{ stop_id: view.live.stop_id }
	return match event {
		'debug-memory-read' { view.read_request()! }
		'debug-memory-continue' { debugger.Command{ ...base, action: .resume } }
		'debug-memory-pause' { debugger.Command{ ...base, action: .pause } }
		'debug-memory-step-into' { debugger.Command{ ...base, action: .step_into } }
		'debug-memory-step-over' { debugger.Command{ ...base, action: .step_over } }
		'debug-memory-step-out' { debugger.Command{ ...base, action: .step_out } }
		'debug-memory-refresh' { debugger.Command{ ...base, action: .refresh } }
		'debug-memory-select-thread' {
			debugger.Command{ ...base, action: .select_thread, thread_id: strconv.parse_int(view.thread_id, 10, 64)! }
		}
		'debug-memory-select-frame' {
			debugger.Command{ ...base, action: .select_frame, frame_id: strconv.parse_int(view.frame_id, 10, 64)! }
		}
		'debug-memory-breakpoints-set' {
			mut addresses := []u64{}
			for item in view.breakpoint_addresses.replace(',', ' ').split_any(' \t\r\n') {
				if item != '' {
					addresses << debugger.resolve_address(item, view.image_base, view.mapping)!
				}
			}
			debugger.Command{ ...base, action: .breakpoints, addresses: addresses }
		}
		'debug-memory-run-to' {
			debugger.Command{ ...base, action: .run_to, address: debugger.resolve_address(view.address, view.image_base, view.mapping)! }
		}
		'debug-memory-watch-set' {
			points := if view.watch_expression.trim_space() == '' {
				[]debugger.Watchpoint{}
			} else {
				[debugger.Watchpoint{ expression: view.watch_expression, access: view.watch_access }]
			}
			debugger.Command{ ...base, action: .watchpoints, watchpoints: points }
		}
		'debug-memory-expand' {
			debugger.Command{ ...base, action: .variables, reference: strconv.parse_int(view.reference, 10, 64)! }
		}
		'debug-memory-evaluate' {
			debugger.Command{ ...base, action: .evaluate, expression: view.expression }
		}
		'debug-memory-set-variable' {
			debugger.Command{ ...base, action: .set_variable, reference: strconv.parse_int(view.reference, 10, 64)!, name: view.variable_name, value: view.variable_value }
		}
		'debug-memory-write' {
			bytes := hex.decode(view.write_hex.replace(' ', '').replace('\n', '').replace('\t', '')) or { return error('Enter complete hexadecimal bytes to write.') }
			debugger.Command{ ...base, action: .write_memory, address: debugger.resolve_address(view.address, view.image_base, view.mapping)!, bytes: bytes }
		}
		else { return error('Unknown debugger action.') }
	}
}

fn (mut app Workbench) handle_debug_memory_event(event string) bool {
	mut view := &app.debug_memory
	if event == 'workspace-debug-memory' {
		app.page = .debug_memory
		return true
	}
	if app.page != .debug_memory || !event.starts_with('debug-memory-') { return false }
	if event.starts_with('debug-memory-tab-') {
		view.tab = event.all_after('debug-memory-tab-')
		return true
	}
	match event {
		'debug-memory-image' { return app.handle_memory_event('workspace-memory') }
		'debug-memory-address' { view.address = ui2.text(event) }
		'debug-memory-length' { view.length = ui2.text(event) }
		'debug-memory-pid' { view.pid = ui2.text(event) }
		'debug-memory-host' { view.host = ui2.text(event) }
		'debug-memory-port' { view.port = ui2.text(event) }
		'debug-memory-args' { view.args = ui2.text(event) }
		'debug-memory-static-base' { view.static_base = ui2.text(event) }
		'debug-memory-runtime-base' { view.runtime_base = ui2.text(event) }
		'debug-memory-map-length' { view.map_length = ui2.text(event) }
		'debug-memory-breakpoint-addresses' { view.breakpoint_addresses = ui2.text(event) }
		'debug-memory-watch-expression' { view.watch_expression = ui2.text(event) }
		'debug-memory-watch-access' { view.watch_access = ui2.text(event) }
		'debug-memory-thread-id' { view.thread_id = ui2.text(event) }
		'debug-memory-frame-id' { view.frame_id = ui2.text(event) }
		'debug-memory-reference' { view.reference = ui2.text(event) }
		'debug-memory-expression' { view.expression = ui2.text(event) }
		'debug-memory-variable-name' { view.variable_name = ui2.text(event) }
		'debug-memory-variable-value' { view.variable_value = ui2.text(event) }
		'debug-memory-write-hex' { view.write_hex = ui2.text(event) }
		'debug-memory-trace-path' { view.trace_path = ui2.text(event) }
		'debug-memory-launch' { view.launch(app.path) }
		'debug-memory-attach' { view.start_session(app.path, .attach) or { view.note = err.msg() } }
		'debug-memory-remote' { view.start_session(app.path, .remote) or { view.note = err.msg() } }
		'debug-memory-end' { view.end() }
		'debug-memory-map' { view.set_mapping() or { view.note = err.msg() } }
		'debug-memory-trace-save' {
			view.trace.save(view.trace_path) or {
				view.note = err.msg()
				return true
			}
			view.note = 'Saved ${view.trace.snapshots.len} captured stops.'
		}
		'debug-memory-trace-load' {
			if view.phase != .idle {
				view.note = 'End the live session before opening a saved trace.'
				return true
			}
			view.trace = debugger.load_trace(view.trace_path, app.path) or {
				view.note = err.msg()
				return true
			}
			view.history = if view.trace.snapshots.len > 0 {
				view.trace.snapshots.len - 1
			} else {
				-1
			}
			view.mapping = view.trace.mapping
			view.note = 'Opened ${view.trace.snapshots.len} captured stops. Historical state is read-only.'
		}
		'debug-memory-history-prev' {
			if view.trace.snapshots.len > 0 {
				view.history = if view.history < 0 {
					view.trace.snapshots.len - 1
				} else if view.history > 0 {
					view.history - 1
				} else {
					0
				}
			}
		}
		'debug-memory-history-next' {
			if view.history >= 0 && view.history + 1 < view.trace.snapshots.len { view.history++ }
		}
		'debug-memory-history-live' { view.history = -1 }
		'debug-memory-open-pc' {
			snapshot := view.snapshot()
			mapping := view.mapping or {
				view.note = 'Set the image mapping first.'
				return true
			}
			for frame in snapshot.frames {
				if frame.id != snapshot.frame_id { continue }
				runtime := debugger.parse_address(frame.ip) or {
					view.note = err.msg()
					return true
				}
				address := mapping.to_static(runtime) or {
					view.note = err.msg()
					return true
				}
				app.open_memory_at('0x${address:x}')
				break
			}
		}
		else {
			if !view.live_stopped() && !(event == 'debug-memory-pause' && view.phase == .running && !view.reading && view.history < 0) {
				return true
			}
			command := view.command_for(event) or {
				view.note = err.msg()
				return true
			}
			view.enqueue(command, 'Waiting for LLDB…')
		}
	}
	return true
}
