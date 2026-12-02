module main

import debugger
import math
import os
import ui2

fn debug_memory_field(id string, value string, caption string, frame ui2.Rect, enabled bool) ui2.Element {
	return ui2.Element{
		...ui2.text_field_with_change_and_submit(id, id, caption, value, frame,
			ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ size: 13, color: text_fg }, ui2.keyboard_default)
		enabled:             enabled
		autocorrect:         false
		accessibility_label: caption
	}
}

fn debug_variable_text(variables []debugger.Variable) string {
	mut lines := []string{}
	for variable in variables {
		child := if variable.reference > 0 { '  [children ${variable.reference}]' } else { '' }
		type_name := if variable.type_name != '' { ' (${variable.type_name})' } else { '' }
		lines << '${variable.name}${type_name} = ${variable.value}${child}'
	}
	return lines.join('\n')
}

fn (view &DebugMemoryView) state_text() string {
	snapshot := view.snapshot()
	if snapshot.stop_id == 0 { return 'State is captured after the target stops.' }
	mut lines := ['Stop ${snapshot.stop_id}  ·  ${snapshot.reason}',
		'Captured at ${snapshot.timestamp} ms since Unix epoch', '', 'THREADS']
	for item in snapshot.threads {
		lines << '${if item.id == snapshot.thread_id { '*' } else { ' ' }} ${item.id}  ${item.name}'
	}
	lines << ['', 'STACK']
	for frame in snapshot.frames {
		mut mapped := ''
		if mapping := view.mapping {
			if runtime := debugger.parse_address(frame.ip) {
				if address := mapping.to_static(runtime) { mapped = '  image:0x${address:x}' }
			}
		}
		lines << '${if frame.id == snapshot.frame_id { '*' } else { ' ' }} frame ${frame.id}  ${frame.ip}${mapped}  ${frame.name}'
		if frame.source.path != '' { lines << '    ${frame.source.path}:${frame.line}' }
	}
	for group in snapshot.groups {
		lines << ['', '${group.name.to_upper()}  [container ${group.reference}]',
			debug_variable_text(group.variables)]
	}
	if snapshot.memory.len > 0 { lines << ['', 'CAPTURED MEMORY'] }
	for memory in snapshot.memory {
		prefix := memory.bytes[..math.min(128, memory.bytes.len)].hex()
		lines << '0x${memory.address:x} (${memory.bytes.len} bytes): ${prefix}${if memory.bytes.len > 128 {
			'…'
		} else {
			''
		}}'
	}
	if snapshot.truncated {
		lines << ['', 'This snapshot reached a thread, stack, or variable display limit.']
	}
	if view.history >= 0 {
		lines << ['', 'Historical snapshot. DAP handles are shown only as captured metadata.']
	}
	return lines.join('\n')
}

fn (app &Workbench) debug_memory_panel(frame ui2.Rect) ui2.Element {
	minimum := if frame.width < 480 { 860.0 } else { 790.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('debug-memory-scroll', frame, workspace_bg, .vertical_only, [
			app.debug_memory_contents(ui2.rect(0, 0, frame.width, minimum)),
		])
	}
	return app.debug_memory_contents(frame)
}

fn (app &Workbench) debug_memory_contents(frame ui2.Rect) ui2.Element {
	view := &app.debug_memory
	width := frame.width
	stopped := view.live_stopped()
	idle := view.phase == .idle
	mut children := [
		label('Debugger', 12, 7, width - 147, 28, 15, text_fg, true),
		workspace_button('debug-memory-image', 'Image Memory', ui2.rect(width - 127, 7, 115, 28), false, true),
		ui2.Element{ ...label(os.file_name(app.path), 12, 40, width - 24, 23, 13, text_fg, false), tooltip: app.path },
		debug_memory_field('debug-memory-args', view.args, 'Program arguments (JSON array)', ui2.rect(12, 70, width - 110, 29), idle),
		workspace_button('debug-memory-launch', 'Launch', ui2.rect(width - 91, 70, 79, 29), false, idle && app.format != '' && os.is_executable(app.path)),
		debug_memory_field('debug-memory-pid', view.pid, 'Process ID', ui2.rect(12, 105, width - 110, 29), idle),
		workspace_button('debug-memory-attach', 'Attach', ui2.rect(width - 91, 105, 79, 29), false, idle && app.format != ''),
		debug_memory_field('debug-memory-host', view.host, 'Debug server host', ui2.rect(12, 140, width - 184, 29), idle),
		debug_memory_field('debug-memory-port', view.port, 'Port', ui2.rect(width - 165, 140, 67, 29), idle),
		workspace_button('debug-memory-remote', 'Remote', ui2.rect(width - 91, 140, 79, 29), false, idle && app.format != ''),
	]
	actions := [
		InstructionAction{ id: 'continue', title: 'Continue', width: 82, enabled: stopped },
		InstructionAction{ id: 'pause', title: 'Pause', width: 62, enabled: view.phase == .running && !view.reading && view.history < 0 },
		InstructionAction{ id: 'step-into', title: 'Step In', width: 70, enabled: stopped && view.capabilities.stepping_granularity },
		InstructionAction{ id: 'step-over', title: 'Step Over', width: 87, enabled: stopped && view.capabilities.stepping_granularity },
		InstructionAction{ id: 'step-out', title: 'Step Out', width: 81, enabled: stopped },
		InstructionAction{ id: 'refresh', title: 'Refresh', width: 75, enabled: stopped },
		InstructionAction{
			id:      'end'
			title:   'End Session'
			width:   104
			enabled: view.phase !in [
				.idle,
				.ending,
			]
		},
	]
	mut x := 12.0
	mut y := 179.0
	for action in actions {
		if x + action.width > width - 12 {
			x = 12
			y += 34
		}
		children << workspace_button('debug-memory-${action.id}', action.title, ui2.rect(x, y, action.width, 28), false, action.enabled)
		x += action.width + 6
	}
	y += 36
	status := if view.note != '' {
		view.note
	} else {
		'Launch, attach to a PID, or connect to an LLDB/GDB remote server.'
	}
	children << ui2.Element{ ...label(status, 12, y, width - 24, 24, 12, muted, false), tooltip: status }
	y += 31
	for index, tab in ['memory', 'state', 'breakpoints', 'trace'] {
		title := match tab {
			'state' { 'State' }
			'breakpoints' { 'Breakpoints' }
			'trace' { 'Trace / Map' }
			else { 'Memory' }
		}
		w := (width - 42) / 4
		children << workspace_button('debug-memory-tab-${tab}', title, ui2.rect(12 + f64(index) * (w + 6), y, w, 29), view.tab == tab, true)
	}
	y += 36
	children << [
		workspace_button('debug-memory-history-prev', 'Previous Stop', ui2.rect(12, y, 109, 28), false, view.trace.snapshots.len > 0),
		workspace_button('debug-memory-history-next', 'Next Stop', ui2.rect(127, y, 87, 28), false, view.history >= 0 && view.history + 1 < view.trace.snapshots.len),
		workspace_button('debug-memory-history-live', 'Live', ui2.rect(220, y, 59, 28), view.history < 0, true),
	]
	y += 32
	snapshot := view.snapshot()
	children << label(if view.history >= 0 {
		'History · stop ${snapshot.stop_id} · captured state only'
	} else {
		'${view.phase} · latest stop ${view.live.stop_id}'
	}, 12, y, width - 24, 23, 12, muted, false)
	y += 28
	match view.tab {
		'memory' { children << view.memory_controls(ui2.rect(0, y, width, frame.height - y)) }
		'state' { children << view.state_controls(ui2.rect(0, y, width, frame.height - y)) }
		'breakpoints' {
			children << view.breakpoint_controls(ui2.rect(0, y, width, frame.height - y))
		}
		else { children << view.trace_controls(ui2.rect(0, y, width, frame.height - y)) }
	}
	return panel(frame, children)
}

fn (view &DebugMemoryView) memory_controls(frame ui2.Rect) ui2.Element {
	width := frame.width
	stopped := view.live_stopped()
	mut children := [
		label('Runtime address, +image offset, or image:0xVA', 12, 0, width - 24, 22, 12, muted, false),
		debug_memory_field('debug-memory-address', view.address, 'Address', ui2.rect(12, 27, width - 188, 29), view.history < 0),
		debug_memory_field('debug-memory-length', view.length, 'Byte count', ui2.rect(width - 169, 27, 67, 29), view.history < 0),
		workspace_button('debug-memory-read', 'Read', ui2.rect(width - 95, 27, 83, 29), false, stopped && view.capabilities.read_memory),
		workspace_button('debug-memory-run-to', 'Run to Address', ui2.rect(12, 62, 127, 28), false, stopped && view.capabilities.instruction_breakpoints),
		workspace_button('debug-memory-open-pc', 'Open Static PC', ui2.rect(145, 62, 127, 28), false, view.mapping != none && view.snapshot().frames.len > 0),
		debug_memory_field('debug-memory-write-hex', view.write_hex, 'Hex bytes to write at Address', ui2.rect(12, 97, width - 118, 29), stopped && view.capabilities.write_memory),
		workspace_button('debug-memory-write', 'Write Bytes', ui2.rect(width - 100, 97, 88, 29), false, stopped && view.capabilities.write_memory),
	]
	if view.history >= 0 {
		children << code_panel('debug-history-memory', 'Captured State', ui2.rect(12, 137, width - 24, math.max(frame.height - 149, 80)), CodeDocument{ text: view.state_text() }, '', false)
	} else if view.bytes.len > 0 {
		children << label('Last read · ${view.bytes.len} bytes at 0x${view.start:x}', 12, 133, width - 24, 22, 12, muted, false)
		capture := MemoryView{ page: MemoryPage{ start: view.start, length: view.bytes.len }, bytes: view.bytes }
		children << capture.memory_dump(ui2.rect(11, 161, width - 22, math.max(frame.height - 172, 80)), view.changes, true)
	}
	return panel(frame, children)
}

fn (view &DebugMemoryView) state_controls(frame ui2.Rect) ui2.Element {
	width := frame.width
	stopped := view.live_stopped()
	mut children := [
		debug_memory_field('debug-memory-thread-id', view.thread_id, 'Thread ID', ui2.rect(12, 0, width - 118, 29), stopped),
		workspace_button('debug-memory-select-thread', 'Thread', ui2.rect(width - 100, 0, 88, 29), false, stopped),
		debug_memory_field('debug-memory-frame-id', view.frame_id, 'Frame ID', ui2.rect(12, 35, width - 118, 29), stopped),
		workspace_button('debug-memory-select-frame', 'Frame', ui2.rect(width - 100, 35, 88, 29), false, stopped),
		debug_memory_field('debug-memory-expression', view.expression, 'Expression / LLDB command (can modify target)', ui2.rect(12, 70, width - 118, 29), stopped),
		workspace_button('debug-memory-evaluate', 'Evaluate', ui2.rect(width - 100, 70, 88, 29), false, stopped),
		debug_memory_field('debug-memory-reference', view.reference, 'Container / children ID', ui2.rect(12, 105, width - 118, 29), stopped),
		workspace_button('debug-memory-expand', 'Expand', ui2.rect(width - 100, 105, 88, 29), false, stopped),
		debug_memory_field('debug-memory-variable-name', view.variable_name, 'Variable or register name', ui2.rect(12, 140, (width - 130) / 2, 29), stopped && view.capabilities.set_variable),
		debug_memory_field('debug-memory-variable-value', view.variable_value, 'New value', ui2.rect(18 + (width - 130) / 2, 140, (width - 130) / 2, 29), stopped && view.capabilities.set_variable),
		workspace_button('debug-memory-set-variable', 'Set Value', ui2.rect(width - 100, 140, 88, 29), false, stopped && view.capabilities.set_variable),
	]
	text := view.state_text() + if view.history < 0 && view.result != '' {
		'\n\nEXPRESSION / EXPANSION\n' + view.result
	} else {
		''
	}
	children << code_panel('debug-state-${view.history}-${view.live.stop_id}', 'Threads, Stack, Registers and Variables', ui2.rect(12, 179, width - 24, math.max(frame.height - 191, 100)), CodeDocument{ text: text }, '', false)
	return panel(frame, children)
}

fn (view &DebugMemoryView) breakpoint_controls(frame ui2.Rect) ui2.Element {
	width := frame.width
	stopped := view.live_stopped()
	mut children := [
		label('Instruction addresses (space/comma separated); empty clears all', 12, 0, width - 24, 23, 12, muted, false),
		debug_memory_field('debug-memory-breakpoint-addresses', view.breakpoint_addresses, 'Runtime, +offset, or image:0xVA addresses', ui2.rect(12, 28, width - 118, 29), stopped),
		workspace_button('debug-memory-breakpoints-set', 'Apply', ui2.rect(width - 100, 28, 88, 29), false, stopped && view.capabilities.instruction_breakpoints),
		label('Watch a pointer expression, e.g. &counter or (int*)0x1234', 12, 68, width - 24, 23, 12, muted, false),
		debug_memory_field('debug-memory-watch-expression', view.watch_expression, 'Pointer expression (empty clears watchpoints)', ui2.rect(12, 96, width - 24, 29), stopped),
		debug_memory_field('debug-memory-watch-access', view.watch_access, 'read, write, or readWrite', ui2.rect(12, 131, width - 118, 29), stopped),
		workspace_button('debug-memory-watch-set', 'Watch', ui2.rect(width - 100, 131, 88, 29), false, stopped && view.capabilities.data_breakpoints),
	]
	mut lines := []string{}
	for point in view.breakpoints {
		lines << '${if point.verified { 'Verified' } else { 'Unverified' }}  ${point.address}  ${point.message}'
	}
	for point in view.watchpoints {
		lines << 'Watchpoint ${point.id}: ${if point.verified { 'Verified' } else { 'Unverified' }}  ${point.message}'
	}
	children << code_panel('debug-breakpoints', 'Breakpoint Verification', ui2.rect(12, 173, width - 24, math.max(frame.height - 185, 100)), CodeDocument{ text: lines.join('\n') }, 'No instruction breakpoints installed.', false)
	return panel(frame, children)
}

fn (view &DebugMemoryView) trace_controls(frame ui2.Rect) ui2.Element {
	width := frame.width
	mut children := [
		debug_memory_field('debug-memory-trace-path', view.trace_path, 'Trace JSON path', ui2.rect(12, 0, width - 24, 29), true),
		workspace_button('debug-memory-trace-save', 'Save Trace', ui2.rect(12, 35, 98, 28), false, view.trace.binary_sha256 != ''),
		workspace_button('debug-memory-trace-load', 'Open Trace', ui2.rect(116, 35, 98, 28), false, view.phase == .idle),
		label('${view.trace.snapshots.len}/${debugger.snapshot_limit} stops retained · ${view.trace.dropped} older stops evicted', 12, 69, width - 24, 23, 12, muted, false),
		label('Explicit image mapping for ASLR correlation', 12, 101, width - 24, 23, 13, text_fg, true),
		debug_memory_field('debug-memory-static-base', view.static_base, 'Static image base (virtual address)', ui2.rect(12, 131, width - 24, 29), view.history < 0),
		debug_memory_field('debug-memory-runtime-base', view.runtime_base, 'Runtime image base', ui2.rect(12, 166, width - 24, 29), view.history < 0),
		debug_memory_field('debug-memory-map-length', view.map_length, 'Image span in bytes (decimal or hexadecimal)', ui2.rect(12, 201, width - 118, 29), view.history < 0),
		workspace_button('debug-memory-map', 'Map', ui2.rect(width - 100, 201, 88, 29), false, view.history < 0),
	]
	text := 'Trace files contain stopped threads, the selected stack and scope values, register banks, and memory explicitly read at each stop.\n\nHistorical inspection is read-only. This is a bounded stop history, not instruction recording or reverse execution.\n\nOpening a trace verifies the SHA-256 of the current executable.\n\nA mapping must refer to the same image base on both sides. For remote targets, set the runtime anchor explicitly when LLDB reports a different module path.'
	children << code_panel('debug-trace-help', 'Trace and Mapping', ui2.rect(12, 243, width - 24, math.max(frame.height - 255, 80)), CodeDocument{ text: text }, '', false)
	return panel(frame, children)
}
