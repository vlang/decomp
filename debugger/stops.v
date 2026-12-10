// SPDX-License-Identifier: MIT
module debugger

import json2
import time

struct Watchpoint {
	address u64
	count   int
	access  string
	data_id string
}

fn (dap &Adapter) publish_stops(note string) {
	mut stops := dap.breakpoint_state.clone()
	stops << dap.watchpoint_state
	dap.publish(Update{ complete: true, stops_changed: true, stop_points: stops, note: note })
}

fn (mut dap Adapter) replace_instruction_stops(addresses &[]u64) ! {
	if !dap.capabilities.instruction_breakpoints {
		return error('This adapter does not support instruction breakpoints.')
	}
	if addresses.len > 256 { return error('At most 256 instruction breakpoints are supported.') }
	mut specs := []json2.Any{}
	for address in *addresses {
		specs << json2.Any({
			'instructionReference': json2.Any('0x${address:x}')
		})
	}
	reply := dap.request('setInstructionBreakpoints', {
		'breakpoints': json2.Any(specs)
	}, 5 * time.second) or {
		dap.unconfirmed_instruction_stops(addresses)
		return err
	}
	reply.check() or {
		dap.unconfirmed_instruction_stops(addresses)
		return err
	}
	if reply.body.breakpoints.len != addresses.len {
		dap.unconfirmed_instruction_stops(addresses)
		return error('LLDB returned an incomplete breakpoint result.')
	}
	mut state := []StopPoint{}
	for i, address in *addresses {
		point := reply.body.breakpoints[i]
		state << StopPoint{ address: address, verified: point.verified, message: point.message }
	}
	dap.breakpoint_state = state
	dap.breakpoints_uncertain = false
	dap.publish_stops('Instruction breakpoint state updated.')
}

fn (mut dap Adapter) unconfirmed_instruction_stops(addresses &[]u64) {
	dap.breakpoints_uncertain = true
	mut state := []StopPoint{}
	if addresses.len > 0 {
		for address in *addresses {
			state << StopPoint{ address: address, message: 'Configuration unconfirmed; prior breakpoints may also remain.' }
		}
	} else {
		for point in dap.breakpoint_state {
			state << StopPoint{ ...point, verified: false, message: 'Removal unconfirmed.' }
		}
	}
	dap.breakpoint_state = state
	dap.publish_stops('Breakpoint configuration is unconfirmed. Clear stops before continuing.')
}

fn (mut dap Adapter) toggle_breakpoint(address u64) ! {
	mut addresses := dap.breakpoints.clone()
	if address in addresses {
		addresses = addresses.filter(it != address)
	} else {
		addresses << address
	}
	dap.replace_instruction_stops(&addresses)!
	dap.breakpoints = addresses
}

fn (mut dap Adapter) restore_instruction_stops() ! {
	addresses := dap.breakpoints.clone()
	dap.replace_instruction_stops(&addresses)!
}

fn (mut dap Adapter) remove_temporary_stop() ! {
	dap.restore_instruction_stops()!
	dap.temporary_stop = none
}

fn (mut dap Adapter) run_to(address u64) ! {
	if !dap.capabilities.instruction_breakpoints {
		return error('This adapter does not support instruction breakpoints.')
	}
	if dap.breakpoints_uncertain || dap.watchpoints_uncertain {
		return error('Breakpoint configuration is unconfirmed; Clear stops before running to an address.')
	}
	mut addresses := dap.breakpoints.clone()
	if address !in addresses { addresses << address }
	if addresses.len > 256 { return error('At most 256 instruction breakpoints are supported.') }
	// Retain cleanup intent even when the set request times out after LLDB has
	// already installed it. Continuing is blocked while that set is uncertain.
	dap.temporary_stop = address
	dap.replace_instruction_stops(&addresses)!
	if !dap.breakpoint_state.any(it.address == address && it.verified) {
		dap.remove_temporary_stop()!
		return error('LLDB could not verify the run-to breakpoint; the process remains paused.')
	}
	dap.execute_control(.resume) or {
		// An error after a continue request can still leave the target running.
		// Keep its stop in place until a confirmed stop allows safe cleanup.
		if dap.phase == .stopped { dap.remove_temporary_stop() or {} }
		return err
	}
}

fn (mut dap Adapter) replace_watchpoints(points []Watchpoint) ! {
	mut specs := []json2.Any{}
	for point in points {
		specs << json2.Any({
			'dataId':     json2.Any(point.data_id)
			'accessType': json2.Any(point.access)
		})
	}
	reply := dap.request('setDataBreakpoints', {
		'breakpoints': json2.Any(specs)
	}, 5 * time.second) or {
		dap.unconfirmed_watchpoints(&points)
		return err
	}
	reply.check() or {
		dap.unconfirmed_watchpoints(&points)
		return err
	}
	if reply.body.breakpoints.len != points.len {
		dap.unconfirmed_watchpoints(&points)
		return error('LLDB returned an incomplete watchpoint result.')
	}
	mut state := []StopPoint{}
	for i, point in points {
		result := reply.body.breakpoints[i]
		state << StopPoint{
			address:  point.address
			count:    point.count
			access:   point.access
			watch:    true
			verified: result.verified
			message:  result.message
		}
	}
	dap.watchpoints = points.clone()
	dap.watchpoint_state = state
	dap.watchpoints_uncertain = false
	dap.publish_stops('Watchpoint state updated; unverified entries show the adapter reason.')
}

fn (mut dap Adapter) unconfirmed_watchpoints(points &[]Watchpoint) {
	dap.watchpoints_uncertain = true
	mut state := []StopPoint{}
	if points.len > 0 {
		for point in *points {
			state << StopPoint{ address: point.address, count: point.count, access: point.access, watch: true, message: 'Configuration unconfirmed; prior watchpoints may also remain.' }
		}
	} else {
		for point in dap.watchpoint_state {
			state << StopPoint{ ...point, verified: false, message: 'Removal unconfirmed.' }
		}
	}
	dap.watchpoint_state = state
	dap.publish_stops('Watchpoint configuration is unconfirmed. Clear stops before continuing.')
}

fn (mut dap Adapter) add_watchpoint(command &Command) ! {
	if !dap.capabilities.data_breakpoints || !dap.capabilities.data_breakpoint_bytes {
		return error('This adapter does not support address-based watchpoints (supportsDataBreakpointBytes).')
	}
	validate_memory(command.address, command.count)!
	if command.access !in ['read', 'write', 'readWrite'] {
		return error('Watchpoint access must be read, write, or readWrite.')
	}
	if dap.watchpoints.len >= 32 {
		return error('At most 32 watchpoints may be requested; hardware limits may be lower.')
	}
	info := dap.request('dataBreakpointInfo', {
		'name':      json2.Any('0x${command.address:x}')
		'asAddress': json2.Any(true)
		'bytes':     json2.Any(command.count)
	}, 5 * time.second)!
	info.check()!
	id := info.body.data_id or { return error('LLDB cannot watch this address: ${info.body.description}') }
	if id == '' { return error('LLDB returned an empty watchpoint identifier.') }
	if info.body.access.len > 0 && command.access !in info.body.access {
		return error('LLDB does not support ${command.access} access at this address.')
	}
	mut points := dap.watchpoints.filter(it.address != command.address)
	points << Watchpoint{ address: command.address, count: command.count, access: command.access, data_id: id }
	dap.replace_watchpoints(points)!
}

fn (mut dap Adapter) clear_stops() ! {
	if dap.capabilities.instruction_breakpoints {
		empty := []u64{}
		dap.replace_instruction_stops(&empty)!
		dap.breakpoints = []
		dap.temporary_stop = none
	}
	if dap.capabilities.data_breakpoints { dap.replace_watchpoints([])! }
	dap.publish_stops('All instruction breakpoints and watchpoints cleared.')
}
