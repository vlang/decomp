// SPDX-License-Identifier: MIT
module debugger

import json2
import os
import strconv

pub const memory_limit = 65536
pub const snapshot_limit = 128
pub const item_limit = 256

pub enum Phase {
	idle
	starting
	running
	stopped
	ending
}

pub enum TargetMode {
	launch
	attach
	remote
}

// Remote sessions use the local image for symbols and an already running
// lldb-server/gdbserver. They never own or terminate the remote process.
pub struct Config {
pub:
	program      string
	adapter      string
	adapter_args []string
	mode         TargetMode
	pid          i64
	host         string = 'localhost'
	port         int
	args         []string
	cwd          string
	module_path  string
}

pub fn (config &Config) clone() Config {
	return Config{
		program:      config.program.clone()
		adapter:      config.adapter.clone()
		adapter_args: config.adapter_args.clone()
		mode:         config.mode
		pid:          config.pid
		host:         config.host.clone()
		port:         config.port
		args:         config.args.clone()
		cwd:          config.cwd.clone()
		module_path:  config.module_path.clone()
	}
}

pub fn (config &Config) validate() ! {
	if config.program == '' { return error('Choose a local executable image first.') }
	if config.mode == .attach && config.pid <= 0 { return error('Enter a positive process ID.') }
	if config.mode == .remote {
		if config.port < 1 || config.port > 65535 {
			return error('Enter a remote port from 1 to 65535.')
		}
		if config.host == '' || config.host.bytes().any(it <= 32 || it == 127) {
			return error('Enter a remote hostname or IP address.')
		}
	}
	if config.args.len > item_limit { return error('Too many program arguments.') }
}

pub fn (config &Config) request() !(string, map[string]json2.Any) {
	config.validate()!
	mut args := {
		'program':       json2.Any(config.program)
		'stopOnEntry':   json2.Any(true)
		'detachOnError': json2.Any(config.mode != .launch)
	}
	match config.mode {
		.launch {
			args['cwd'] = json2.Any(if config.cwd == '' {
				os.dir(config.program)
			} else {
				config.cwd
			})
			mut values := []json2.Any{cap: config.args.len}
			for argument in config.args { values << json2.Any(argument.clone()) }
			args['args'] = json2.Any(values)
			args['disableASLR'] = json2.Any(false)
			return 'launch', args
		}
		.attach { args['pid'] = json2.Any(config.pid) }
		.remote {
			args['gdb-remote-hostname'] = json2.Any(config.host)
			args['gdb-remote-port'] = json2.Any(config.port)
		}
	}
	return 'attach', args
}

pub fn (config &Config) disconnect_arguments() map[string]json2.Any {
	return {
		'terminateDebuggee': json2.Any(config.mode == .launch)
	}
}

pub enum Action {
	read
	resume
	pause
	step_into
	step_over
	step_out
	refresh
	select_thread
	select_frame
	breakpoints
	run_to
	watchpoints
	variables
	evaluate
	set_variable
	write_memory
}

pub struct Command {
pub:
	action      Action
	request_id  u64
	stop_id     u64
	address     u64
	count       int
	thread_id   i64
	frame_id    i64
	reference   i64
	expression  string
	name        string
	value       string
	bytes       []u8
	addresses   []u64
	watchpoints []Watchpoint
}

pub struct Watchpoint {
pub:
	expression string
	access     string = 'write'
}

pub struct Thread {
pub:
	id   i64
	name string
}

pub struct Frame {
pub:
	id     i64
	name   string
	ip     string @[json: 'instructionPointerReference']
	line   int
	source Source
}

pub struct Source {
pub:
	name string
	path string
}

pub struct Scope {
pub:
	name      string
	reference i64    @[json: 'variablesReference']
	hint      string @[json: 'presentationHint']
	expensive bool
}

pub struct Variable {
pub:
	name             string
	value            string
	type_name        string @[json: 'type']
	reference        i64    @[json: 'variablesReference']
	evaluate_name    string @[json: 'evaluateName']
	memory_reference string @[json: 'memoryReference']
}

pub struct VariableGroup {
pub:
	name      string
	reference i64
	variables []Variable
}

pub struct Breakpoint {
pub:
	id       i64
	verified bool
	message  string
	address  string @[json: 'instructionReference']
}

pub struct Memory {
pub:
	address u64
	bytes   []u8
}

// Values belong to one stop. DAP frame/variable handles in a snapshot are not
// valid once execution resumes; historical inspection never sends requests.
pub struct Snapshot {
pub:
	stop_id   u64
	timestamp i64
	reason    string
	thread_id i64
	frame_id  i64
	threads   []Thread
	frames    []Frame
	groups    []VariableGroup
	memory    []Memory
	truncated bool
}

pub struct Update {
pub:
	phase               ?Phase
	image_base          ?u64
	capabilities        ?Capabilities
	complete            bool
	ended               bool
	address             u64
	bytes               []u8
	snapshot            ?Snapshot
	breakpoints         []Breakpoint
	breakpoints_changed bool
	watchpoints         []Breakpoint
	watchpoints_changed bool
	variables           []Variable
	variables_reference i64
	invalidate_memory   bool
	stop_id             u64
	current_stop_id     u64
	memory_epoch        u64
	completed_id        u64
	result              string
	note                string
}

pub fn (snapshot &Snapshot) clone() Snapshot {
	mut groups := []VariableGroup{cap: snapshot.groups.len}
	for group in snapshot.groups {
		groups << VariableGroup{ name: group.name.clone(), reference: group.reference, variables: group.variables.clone() }
	}
	mut memory := []Memory{cap: snapshot.memory.len}
	for range in snapshot.memory {
		memory << Memory{ address: range.address, bytes: range.bytes.clone() }
	}
	return Snapshot{
		stop_id:   snapshot.stop_id
		timestamp: snapshot.timestamp
		reason:    snapshot.reason.clone()
		thread_id: snapshot.thread_id
		frame_id:  snapshot.frame_id
		threads:   snapshot.threads.clone()
		frames:    snapshot.frames.clone()
		groups:    groups
		memory:    memory
		truncated: snapshot.truncated
	}
}

// Both anchors are explicit; '+' addresses are offsets from runtime_base,
// while 'image:' addresses are static virtual addresses. No signed slide is
// necessary, so images rebased below their preferred base are also supported.
pub struct AddressMap {
pub:
	static_base  u64
	runtime_base u64
	length       u64
}

pub fn parse_address(text string) !u64 {
	value := text.trim_space()
	if value == '' || value.starts_with('-') { return error('Invalid address.') }
	return strconv.parse_uint(value, 0, 64) or { return error('Invalid address.') }
}

pub fn (mapping &AddressMap) to_runtime(address u64) !u64 {
	if mapping.length == 0 || address < mapping.static_base || address - mapping.static_base >= mapping.length {
		return error('The static address is outside the mapped image.')
	}
	offset := address - mapping.static_base
	if offset > ~u64(0) - mapping.runtime_base { return error('Runtime address overflow.') }
	return mapping.runtime_base + offset
}

pub fn (mapping &AddressMap) to_static(address u64) !u64 {
	if mapping.length == 0 || address < mapping.runtime_base || address - mapping.runtime_base >= mapping.length {
		return error('The runtime address is outside the mapped image.')
	}
	offset := address - mapping.runtime_base
	if offset > ~u64(0) - mapping.static_base { return error('Static address overflow.') }
	return mapping.static_base + offset
}

pub fn resolve_address(text string, runtime_base ?u64, mapping ?AddressMap) !u64 {
	value := text.trim_space()
	if value.starts_with('image:') {
		map_ := mapping or { return error('Set the static and runtime image mapping first.') }
		return map_.to_runtime(parse_address(value[6..])!)
	}
	if value.starts_with('+') {
		base := runtime_base or { return error('The debugger has not reported the image base. Enter a runtime address or set the mapping.') }
		offset := parse_address(value[1..])!
		if offset > ~u64(0) - base {
			return error('The image offset overflows the runtime address.')
		}
		return base + offset
	}
	return parse_address(value)
}
