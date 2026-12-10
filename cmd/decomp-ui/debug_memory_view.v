module main

import debugger
import math
import os
import ui

fn debug_memory_field(id string, value string, caption string, frame ui.Rect, enabled bool) ui.Element {
	return ui.Element{
		...ui.text_field_with_change(id, caption, value, frame,
			ui.BoxStyle{ bg: header_bg, radius: 5 }, ui.TextStyle{ size: 13, color: text_fg }, ui.keyboard_default)
		enabled:             enabled
		autocorrect:         false
		accessibility_label: caption
	}
}

struct DebugButton {
	event   string
	title   string
	width   f64
	enabled bool
	active  bool
}

fn debug_button_row(buttons []DebugButton, width f64, mut children []ui.Element, start f64) f64 {
	mut x := 12.0
	mut y := start
	for button in buttons {
		if x > 12 && x + button.width + 12 > width {
			x = 12
			y += 34
		}
		children << workspace_button('debug-memory-${button.event}', button.title,
			ui.rect(x, y, button.width, 28), button.active, button.enabled)
		x += button.width + 6
	}
	return y + 36
}

fn debug_snapshot_text(snapshot &debugger.Snapshot, stops []debugger.StopPoint, caps &debugger.Capabilities) string {
	mut lines := []string{}
	if snapshot.recorded_at != '' {
		lines << 'Captured ${snapshot.recorded_at} UTC · ${snapshot.reason}'
	}
	lines << 'Thread IDs (choose one below, then Inspect):'
	for item in snapshot.threads {
		lines << '${if item.id == snapshot.thread_id { '→' } else { ' ' }} ${item.id}  ${item.name}'
	}
	lines << '\nStack frames (frame IDs are adapter handles):'
	for frame in snapshot.frames {
		location := if frame.source.path != '' {
			'  ${frame.source.path}:${frame.line}'
		} else {
			''
		}
		lines << '${if frame.id == snapshot.frame_id { '→' } else { ' ' }} ${frame.id}  ${frame.instruction_pointer}  ${frame.name}${location}'
	}
	for group in snapshot.groups {
		lines << '\n${group.name} · reference ${group.reference}'
		for variable in group.variables {
			children := if variable.reference > 0 {
				'  [children: ${variable.reference}]'
			} else {
				''
			}
			typ := if variable.typ != '' { ' (${variable.typ})' } else { '' }
			lines << '  ${variable.name}${typ} = ${variable.value}${children}'
		}
		if group.note != '' { lines << group.note }
	}
	if snapshot.note != '' { lines << '\n${snapshot.note}' }
	lines << '\nInstruction breakpoints and watchpoints:'
	if stops.len == 0 { lines << '  None' }
	for stop in stops {
		kind := if stop.watch { 'watch ${stop.access}, ${stop.count} bytes' } else { 'breakpoint' }
		status := if stop.verified { 'verified' } else { 'unverified' }
		lines << '  0x${stop.address:x} ${kind} · ${status} ${stop.message}'
	}
	lines << '\nAdapter capabilities:'
	lines << '  Memory reads: ${caps.read_memory}; instruction stepping: ${caps.stepping_granularity}'
	lines << '  Instruction breakpoints: ${caps.instruction_breakpoints}; address watchpoints: ${caps.data_breakpoints && caps.data_breakpoint_bytes}'
	lines << 'Unavailable controls require support from the installed LLDB adapter.'
	return lines.join('\n')
}

fn (app &Workbench) debug_memory_contents(frame ui.Rect) ui.Element {
	view := &app.debug_memory
	width := frame.width
	idle := view.phase == .idle
	stopped := view.phase == .stopped && !view.reading
	mut children := [
		label('Debugger', 12, 7, width - 147, 28, 15, text_fg, true),
		workspace_button('debug-memory-image', 'Image Memory', ui.rect(width - 127, 7, 115, 28), false, true),
		ui.Element{ ...label(os.file_name(app.path), 12, 40, width - 24, 25, 13, text_fg, false), tooltip: app.path },
	]
	mut y := debug_button_row([
		DebugButton{ event: 'mode-launch', title: 'Launch', width: 75, enabled: idle, active: view.mode == .launch },
		DebugButton{ event: 'mode-attach', title: 'Attach PID', width: 88, enabled: idle, active: view.mode == .attach },
		DebugButton{ event: 'mode-remote', title: 'Remote', width: 78, enabled: idle, active: view.mode == .remote },
		DebugButton{ event: 'launch', title: 'Start', width: 65, enabled: idle && app.path != '' },
		DebugButton{
			event:   'end'
			title:   if view.mode == .launch { 'End' } else { 'Detach' }
			width:   73
			enabled: view.phase !in [
				.idle,
				.ending,
			]
		},
	], width, mut children, 73)
	if view.mode == .attach {
		children << debug_memory_field('debug-memory-pid', view.pid, 'Process ID', ui.rect(12, y, width - 24, 29), idle)
		y += 36
	} else if view.mode == .remote {
		children << debug_memory_field('debug-memory-host', view.host, 'Remote host', ui.rect(12, y, width - 118, 29), idle)
		children << debug_memory_field('debug-memory-port', view.port, 'TCP port', ui.rect(width - 100, y, 88, 29), idle)
		y += 36
		children << debug_memory_field('debug-memory-module-path', view.module_path, 'Exact remote module path (for static correlation)', ui.rect(12, y, width - 24, 29), idle)
		y += 36
	}
	y = debug_button_row([
		DebugButton{ event: 'continue', title: 'Continue', width: 80, enabled: stopped },
		DebugButton{
			event:   'pause'
			title:   'Pause'
			width:   65
			enabled: view.phase in [
				.running,
				.unknown,
			] && !view.reading
		},
		DebugButton{ event: 'step-in', title: 'Step instruction', width: 124, enabled: stopped && view.capabilities.stepping_granularity },
		DebugButton{ event: 'step-over', title: 'Step over', width: 88, enabled: stopped && view.capabilities.stepping_granularity },
		DebugButton{ event: 'step-out', title: 'Step out', width: 77, enabled: stopped },
	], width, mut children, y)
	base := if address := view.image_base {
		'Loaded image 0x${address:x}; enter its preferred static base below.'
	} else {
		'Loaded image base is not yet available.'
	}
	children << label(base, 12, y, width - 24, 24, 12, muted, false)
	y += 27
	children << debug_memory_field('debug-memory-static-base', view.static_base, 'Preferred static image base (for @addresses)', ui.rect(12, y, width - 24, 29), view.phase != .ending)
	y += 36
	children << debug_memory_field('debug-memory-address', view.address, 'Runtime address, +offset, or @static address', ui.rect(12, y, width - 118, 29), view.phase != .ending)
	children << debug_memory_field('debug-memory-length', view.length, 'Read bytes', ui.rect(width - 100, y, 88, 29), view.phase != .ending)
	y += 36
	y = debug_button_row([
		DebugButton{ event: 'read', title: 'Read memory', width: 111, enabled: stopped && view.capabilities.read_memory },
		DebugButton{ event: 'break', title: 'Toggle breakpoint', width: 141, enabled: stopped && view.capabilities.instruction_breakpoints },
		DebugButton{ event: 'run-to', title: 'Run to address', width: 119, enabled: stopped && view.capabilities.instruction_breakpoints },
		DebugButton{ event: 'clear-stops', title: 'Clear stops', width: 97, enabled: stopped },
	], width, mut children, y)
	children << debug_memory_field('debug-memory-watch-length', view.watch_length, 'Watch bytes', ui.rect(12, y, 80, 29), view.phase != .ending)
	children << workspace_button('debug-memory-watch-access', view.watch_access, ui.rect(98, y, 88, 29), false, view.phase != .ending)
	children << workspace_button('debug-memory-watch', 'Watch address', ui.rect(192, y, 119, 29), false, stopped && view.capabilities.data_breakpoints && view.capabilities.data_breakpoint_bytes)
	y += 36
	status := if view.note != '' {
		view.note
	} else {
		'Launch, attach to a PID, or connect to an LLDB/gdb-remote target.'
	}
	children << code_panel_note('debug-status', status, ui.rect(12, y, width - 24, 42), 12)
	y += 48
	y = debug_button_row([
		DebugButton{ event: 'tab-state', title: 'State', width: 70, enabled: true, active: view.tab == 'state' },
		DebugButton{ event: 'tab-memory', title: 'Memory', width: 77, enabled: true, active: view.tab == 'memory' },
		DebugButton{ event: 'tab-history', title: 'History (${view.trace.records.len})', width: 110, enabled: true, active: view.tab == 'history' },
	], width, mut children, y)
	if view.tab == 'state' {
		children << debug_memory_field('debug-memory-thread', view.thread_id, 'Thread ID', ui.rect(12, y, 90, 29), stopped)
		children << debug_memory_field('debug-memory-frame', view.frame_id, 'Frame ID', ui.rect(108, y, 90, 29), stopped)
		children << workspace_button('debug-memory-inspect', 'Inspect', ui.rect(204, y, 82, 29), false, stopped)
		y += 36
		children << debug_memory_field('debug-memory-reference', view.reference, 'Child reference', ui.rect(12, y, 142, 29), stopped)
		children << workspace_button('debug-memory-expand', 'Expand', ui.rect(160, y, 82, 29), false, stopped)
		y += 36
		children << workspace_button('debug-memory-static-pc', 'Open static PC', ui.rect(12, y, 121, 29), false, view.displayed_snapshot().frames.len > 0)
		y += 36
	}
	if view.tab == 'history' {
		children << label('Last ${debugger.trace_record_limit} captures / 64 MiB; stopped state and read memory.', 12, y, width - 24, 25, 12, muted, false)
		y += 30
		children << debug_memory_field('debug-memory-trace-path', view.trace_path, 'Trace JSON file', ui.rect(12, y, width - 24, 29), true)
		y += 36
		y = debug_button_row([
			DebugButton{ event: 'trace-save', title: 'Save trace', width: 88, enabled: view.trace.records.len > 0 },
			DebugButton{ event: 'trace-load', title: 'Load trace', width: 88, enabled: idle && app.path != '' },
			DebugButton{ event: 'history-prev', title: 'Previous', width: 82, enabled: view.trace.records.len > 0 && view.history_index != 0 },
			DebugButton{ event: 'history-next', title: 'Next', width: 60, enabled: view.history_index >= 0 && view.history_index + 1 < view.trace.records.len },
			DebugButton{ event: 'history-live', title: 'Live', width: 60, enabled: true, active: view.history_index < 0 },
		], width, mut children, y)
		caption := if view.history_index >= 0 {
			'Historical capture ${view.history_index + 1} / ${view.trace.records.len} · read only'
		} else {
			'Latest live state · no reverse execution'
		}
		children << label(caption, 12, y, width - 24, 25, 12, muted, false)
		y += 30
	}
	if view.tab == 'memory' {
		if view.bytes.len > 0 {
			children << label('Last read · ${view.bytes.len} bytes at 0x${view.start:x}', 12, y, width - 24, 22, 12, muted, false)
			y += 27
			capture := MemoryView{ page: MemoryPage{ start: view.start, length: view.bytes.len }, bytes: view.bytes }
			children << capture.memory_dump(ui.rect(11, y, width - 22, math.max(frame.height - y - 11, 220)), view.changes, true)
		} else {
			children << label('Read an address while stopped to capture memory.', 12, y, width - 24, 28, 13, muted, false)
		}
	} else {
		snapshot := view.displayed_snapshot()
		mut stops := view.stop_points.clone()
		mut caps := view.capabilities
		if view.history_index >= 0 && view.history_index < view.trace.records.len {
			stops = view.trace.records[view.history_index].stop_points.clone()
			caps = view.trace.records[view.history_index].capabilities
		}
		mut text := debug_snapshot_text(&snapshot, stops, &caps)
		if view.tab == 'history' && view.history_index >= 0 && view.history_index < view.trace.records.len {
			record := &view.trace.records[view.history_index]
			if record.bytes.len > 0 {
				text += '\n\nCaptured memory at 0x${record.address:x} (${record.bytes.len} bytes):\n'
				for offset := 0; offset < record.bytes.len; offset += 16 {
					end := math.min(offset + 16, record.bytes.len)
					text += '0x${record.address + u64(offset):x}  ${record.bytes[offset..end].hex()}\n'
				}
			}
		}
		children << code_panel_note('debug-state', text, ui.rect(12, y, width - 24, math.max(frame.height - y - 12, 240)), 12)
	}
	return panel(frame, children)
}

fn (app &Workbench) debug_memory_panel(frame ui.Rect) ui.Element {
	width := math.max(frame.width, 340)
	height := math.max(frame.height, if width < 570 { 980.0 } else { 850.0 })
	content := app.debug_memory_contents(ui.rect(0, 0, width, height))
	if frame.height < height || frame.width < width {
		return ui.scroll('debugger-controls-scroll', frame, panel_bg, [content])
	}
	return app.debug_memory_contents(frame)
}
