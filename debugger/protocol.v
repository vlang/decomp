// SPDX-License-Identifier: MIT
module debugger

import encoding.base64
import json2
import strconv

const message_limit = 8 * 1024 * 1024

struct WireRequest {
	seq       int
	kind      string = 'request' @[json: 'type']
	command   string
	arguments map[string]json2.Any
}

struct WireMessage {
	kind        string @[json: 'type']
	command     string
	event       string
	request_seq int
	success     bool
	message     string
	body        WireBody
}

struct WireBody {
	Capabilities
	address     string
	data        string
	thread      i64 @[json: 'threadId']
	threads     []Thread
	frames      []StackFrame @[json: 'stackFrames']
	scopes      []WireScope
	variables   []Variable
	breakpoints []WireBreakpoint
	data_id     ?string  @[json: 'dataId']
	access      []string @[json: 'accessTypes']
	exit_code   int      @[json: 'exitCode']
	description string
	reason      string
	module      WireModule
}

struct WireModule {
	id   json2.Any = json2.Null{}
	path string
	name string
	base string @[json: 'addressRange']
}

struct WireScope {
	name      string
	hint      string @[json: 'presentationHint']
	reference i64    @[json: 'variablesReference']
}

struct WireBreakpoint {
	verified bool
	message  string
}

fn parse_message(buffer string) !(WireMessage, int) {
	separator := buffer.index('\r\n\r\n') or {
		if buffer.len > 1024 { return error('Invalid debugger message header.') }
		return WireMessage{}, 0
	}
	if separator > 1024 { return error('Debugger message header is too long.') }
	mut length := 0
	mut found := false
	for line in buffer[..separator].split('\r\n') {
		if line.all_before(':').to_lower() == 'content-length' {
			if found { return error('Duplicate debugger message length.') }
			found = true
			length = strconv.atoi(line.all_after(':').trim_space()) or {
				return error('Invalid debugger message length.')
			}
		}
	}
	if !found || length <= 0 || length > message_limit {
		return error('Invalid debugger message length.')
	}
	start := separator + 4
	if buffer.len < start + length { return WireMessage{}, 0 }
	message := json2.decode[WireMessage](buffer[start..start + length]) or {
		return error('Invalid debugger message.')
	}
	if message.kind !in ['request', 'response', 'event'] {
		return error('Invalid debugger message type.')
	}
	return message, start + length
}

fn (message &WireMessage) check() ! {
	if !message.success {
		return error(if message.message == '' {
			'LLDB could not complete ${message.command}.'
		} else {
			message.message
		})
	}
}

fn memory_reply(reply &WireMessage, command &Command) !Update {
	reply.check()!
	validate_memory(command.address, command.count)!
	address := strconv.parse_uint(reply.body.address, 0, 64) or { return error('Invalid memory reply address.') }
	// Reject malformed encodings before decoding: base64.decode tolerates them.
	if reply.body.data.len % 4 != 0 || reply.body.data.len > ((command.count + 2) / 3) * 4 {
		return error('Invalid memory reply data.')
	}
	bytes := base64.decode(reply.body.data)
	if base64.encode(bytes) != reply.body.data || address != command.address || bytes.len == 0 || bytes.len > command.count {
		return error('LLDB returned invalid bytes for the requested range.')
	}
	return Update{
		complete: true
		address:  address
		bytes:    bytes
		note:     'Read ${bytes.len} of ${command.count} requested bytes.'
	}
}
