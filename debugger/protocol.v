// SPDX-License-Identifier: MIT
module debugger

import json2
import strconv

pub const message_limit = 8 * 1024 * 1024

pub struct WireRequest {
pub:
	seq       int
	kind      string = 'request' @[json: 'type']
	command   string
	arguments map[string]json2.Any
}

pub struct Message {
pub:
	seq         int
	kind        string @[json: 'type']
	command     string
	event       string
	request_seq int
	success     bool
	message     string
	body        Body
}

pub struct Capabilities {
pub:
	read_memory             bool @[json: 'supportsReadMemoryRequest']
	write_memory            bool @[json: 'supportsWriteMemoryRequest']
	instruction_breakpoints bool @[json: 'supportsInstructionBreakpoints']
	data_breakpoints        bool @[json: 'supportsDataBreakpoints']
	stepping_granularity    bool @[json: 'supportsSteppingGranularity']
	set_variable            bool @[json: 'supportsSetVariable']
	configuration_done      bool @[json: 'supportsConfigurationDoneRequest']
}

pub struct Body {
pub:
	// Initialize returns capabilities directly in body.
	read_memory             bool @[json: 'supportsReadMemoryRequest']
	write_memory            bool @[json: 'supportsWriteMemoryRequest']
	instruction_breakpoints bool @[json: 'supportsInstructionBreakpoints']
	data_breakpoints        bool @[json: 'supportsDataBreakpoints']
	stepping_granularity    bool @[json: 'supportsSteppingGranularity']
	set_variable            bool @[json: 'supportsSetVariable']
	configuration_done      bool @[json: 'supportsConfigurationDoneRequest']
	address                 string
	data                    string
	unreadable_bytes        int @[json: 'unreadableBytes']
	bytes_written           int @[json: 'bytesWritten']
	thread                  i64 @[json: 'threadId']
	threads                 []Thread
	frames                  []Frame @[json: 'stackFrames']
	total_frames            int     @[json: 'totalFrames']
	scopes                  []Scope
	variables               []Variable
	breakpoints             []Breakpoint
	data_id                 ?string  @[json: 'dataId']
	access_types            []string @[json: 'accessTypes']
	result                  string
	value                   string
	reference               i64 @[json: 'variablesReference']
	exit_code               int @[json: 'exitCode']
	description             string
	reason                  string
	module                  Module
	output                  string
}

pub struct Module {
pub:
	path string
	base string @[json: 'addressRange']
}

pub fn (body &Body) capabilities() Capabilities {
	return Capabilities{
		read_memory:             body.read_memory
		write_memory:            body.write_memory
		instruction_breakpoints: body.instruction_breakpoints
		data_breakpoints:        body.data_breakpoints
		stepping_granularity:    body.stepping_granularity
		set_variable:            body.set_variable
		configuration_done:      body.configuration_done
	}
}

// Length is a UTF-8 byte count. The framing parser can be fed fragmented or
// adjacent messages and retains no unbounded input or adapter pointers.
pub fn parse_message(buffer string) !(Message, int) {
	separator := buffer.index('\r\n\r\n') or {
		if buffer.len > 1024 { return error('Invalid debugger message header.') }
		return Message{}, 0
	}
	if separator > 1024 { return error('Debugger message header is too long.') }
	mut length := 0
	mut seen := false
	for line in buffer[..separator].split('\r\n') {
		if line.all_before(':').to_lower() == 'content-length' {
			if seen { return error('Duplicate debugger message length.') }
			seen = true
			length = strconv.atoi(line.all_after(':').trim_space()) or { return error('Invalid debugger message length.') }
		}
	}
	if !seen || length <= 0 || length > message_limit {
		return error('Invalid debugger message length.')
	}
	start := separator + 4
	if buffer.len < start + length { return Message{}, 0 }
	message := json2.decode[Message](buffer[start..start + length]) or { return error('Invalid debugger message.') }
	if message.kind !in ['event', 'request', 'response'] {
		return error('Invalid debugger message type.')
	}
	return message, start + length
}

pub fn (message &Message) check() ! {
	if !message.success {
		return error(if message.message == '' {
			'LLDB could not complete ${message.command}.'
		} else {
			message.message
		})
	}
}

pub fn instruction_breakpoint_arguments(addresses []u64) !map[string]json2.Any {
	if addresses.len > item_limit {
		return error('At most ${item_limit} instruction breakpoints are supported.')
	}
	mut breakpoints := []json2.Any{}
	mut seen := map[u64]bool{}
	for address in addresses {
		if address in seen { return error('Duplicate instruction breakpoint address.') }
		seen[address] = true
		breakpoints << json2.Any({
			'instructionReference': json2.Any('0x${address:x}')
		})
	}
	return {
		'breakpoints': json2.Any(breakpoints)
	}
}
