// SPDX-License-Identifier: MIT
// A bounded LLDB Debug Adapter Protocol client shared by analyst frontends.
module debugger

import strconv
import json2

pub const memory_limit = 65536
pub const trace_record_limit = 512

pub enum Phase {
	idle
	starting
	running
	stopped
	unknown
	ending
}

pub enum Mode {
	launch
	attach
	remote
}

pub enum Action {
	read
	resume
	pause
	step_in
	step_over
	step_out
	run_to
	breakpoint
	watchpoint
	clear_breakpoints
	inspect
	variables
}

pub struct StartOptions {
pub:
	path        string
	mode        Mode
	pid         i64
	remote_host string = 'localhost'
	remote_port int
	module_path string
}

pub fn (options &StartOptions) validate() ! {
	if options.path == '' { return error('Choose the executable image first.') }
	if options.mode == .attach && options.pid <= 0 {
		return error('Enter a positive process ID.')
	}
	if options.mode == .remote {
		if options.remote_port < 1 || options.remote_port > 65535 {
			return error('Enter a remote port from 1 to 65535.')
		}
		if options.remote_host.trim_space() == '' || options.remote_host.contains_any('\r\n\x00') {
			return error('Enter a remote hostname or IP address.')
		}
	}
}

pub struct Command {
pub:
	action    Action
	address   u64
	count     int
	thread_id i64
	frame_id  i64 = -1
	reference i64
	access    string = 'write'
}

pub struct Capabilities {
pub:
	read_memory             bool @[json: 'supportsReadMemoryRequest']
	instruction_breakpoints bool @[json: 'supportsInstructionBreakpoints']
	data_breakpoints        bool @[json: 'supportsDataBreakpoints']
	data_breakpoint_bytes   bool @[json: 'supportsDataBreakpointBytes']
	stepping_granularity    bool @[json: 'supportsSteppingGranularity']
	configuration_done      bool @[json: 'supportsConfigurationDoneRequest']
}

pub struct Thread {
pub:
	id   i64
	name string
}

pub struct Source {
pub:
	name string
	path string
}

pub struct StackFrame {
pub:
	id                  i64
	name                string
	line                int
	source              Source
	instruction_pointer string                   @[json: 'instructionPointerReference']
	module_id           json2.Any = json2.Null{} @[json: 'moduleId']
}

pub struct Variable {
pub:
	name      string
	value     string
	typ       string @[json: 'type']
	reference i64    @[json: 'variablesReference']
}

pub struct VariableGroup {
pub:
	name      string
	reference i64
	variables []Variable
	note      string
}

fn (group &VariableGroup) clone() VariableGroup {
	return VariableGroup{ name: group.name.clone(), reference: group.reference, variables: group.variables.clone(), note: group.note.clone() }
}

pub struct Snapshot {
pub:
	recorded_at  string
	reason       string
	thread_id    i64
	frame_id     i64 = -1
	threads      []Thread
	frames       []StackFrame
	groups       []VariableGroup
	note         string
	image_module string
}

pub fn (snapshot &Snapshot) clone() Snapshot {
	return Snapshot{
		...snapshot
		recorded_at:  snapshot.recorded_at.clone()
		reason:       snapshot.reason.clone()
		threads:      snapshot.threads.clone()
		frames:       snapshot.frames.clone()
		groups:       snapshot.groups.clone()
		note:         snapshot.note.clone()
		image_module: snapshot.image_module.clone()
	}
}

pub fn (snapshot &Snapshot) mapped_pc(runtime_base u64, preferred_base u64) !u64 {
	for frame in snapshot.frames {
		if frame.id != snapshot.frame_id { continue }
		if snapshot.image_module == '' || module_identity(frame.module_id) != snapshot.image_module {
			return error('The selected frame is not identified as part of the opened executable image.')
		}
		pc := strconv.parse_uint(frame.instruction_pointer, 0, 64) or { return error('LLDB did not report an instruction address.') }
		return static_address(pc, runtime_base, preferred_base)
	}
	return error('No selected stack frame has an instruction address.')
}

pub struct StopPoint {
pub:
	address  u64
	verified bool
	message  string
	watch    bool
	count    int
	access   string
}

pub struct Update {
pub:
	phase           ?Phase
	capabilities    ?Capabilities
	image_base      ?u64
	snapshot        ?Snapshot
	memory_snapshot ?Snapshot
	mapping_changed bool
	stop_points     []StopPoint
	stops_changed   bool
	complete        bool
	ended           bool
	address         u64
	bytes           []u8
	note            string
}

fn module_identity(id json2.Any) string {
	if id is json2.Null { return '' }
	return id.json_str()
}

// Address inputs are runtime addresses, +module offsets, or @static addresses.
// Static addresses require an explicit preferred image base; this avoids
// guessing a PE/Mach-O base or treating an ELF executable as position independent.
pub fn resolve_address(value string, runtime_base ?u64, static_base ?u64) !u64 {
	text := value.trim_space()
	if text == '' { return error('Enter an address, +image offset, or @static address.') }
	prefix := text[0]
	number := if prefix in [`+`, `@`] { text[1..] } else { text }
	if number == '' || number.starts_with('-') { return error('Invalid debugger address.') }
	mut address := strconv.parse_uint(number, 0, 64) or { return error('Invalid debugger address.') }
	if prefix in [`+`, `@`] {
		base := runtime_base or { return error('LLDB has not reported the loaded image base.') }
		if prefix == `@` {
			preferred := static_base or { return error('Enter the preferred static image base first.') }
			if address < preferred {
				return error('The static address precedes the preferred image base.')
			}
			address -= preferred
		}
		if address > ~u64(0) - base {
			return error('The image offset overflows the runtime address.')
		}
		address += base
	}
	return address
}

pub fn static_address(runtime u64, runtime_base u64, preferred_base u64) !u64 {
	if runtime < runtime_base {
		return error('The runtime address precedes the loaded image base.')
	}
	offset := runtime - runtime_base
	if offset > ~u64(0) - preferred_base { return error('The static address overflows.') }
	return preferred_base + offset
}

fn validate_memory(address u64, count int) ! {
	if count < 1 || count > memory_limit {
		return error('Byte count must be from 1 to ${memory_limit}.')
	}
	if u64(count - 1) > ~u64(0) - address { return error('The memory range overflows.') }
}
