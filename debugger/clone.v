// SPDX-License-Identifier: MIT
module debugger

// Explicit clones work in both ownership builds of the reusable module and
// the workbench's normal-GC UI build. In particular a response must not borrow
// strings from an owning map entry that is removed before it is returned.
pub fn (value &Thread) clone() Thread {
	return Thread{ id: value.id, name: value.name.clone() }
}

pub fn (value &Source) clone() Source {
	return Source{ name: value.name.clone(), path: value.path.clone() }
}

pub fn (value &Frame) clone() Frame {
	return Frame{ id: value.id, name: value.name.clone(), ip: value.ip.clone(), line: value.line, source: value.source.clone() }
}

pub fn (value &Scope) clone() Scope {
	return Scope{ name: value.name.clone(), reference: value.reference, hint: value.hint.clone(), expensive: value.expensive }
}

pub fn (value &Variable) clone() Variable {
	return Variable{
		name:             value.name.clone()
		value:            value.value.clone()
		type_name:        value.type_name.clone()
		reference:        value.reference
		evaluate_name:    value.evaluate_name.clone()
		memory_reference: value.memory_reference.clone()
	}
}

pub fn (value &VariableGroup) clone() VariableGroup {
	mut variables := []Variable{cap: value.variables.len}
	for variable in value.variables { variables << variable.clone() }
	return VariableGroup{ name: value.name.clone(), reference: value.reference, variables: variables }
}

pub fn (value &Breakpoint) clone() Breakpoint {
	return Breakpoint{ id: value.id, verified: value.verified, message: value.message.clone(), address: value.address.clone() }
}

pub fn (value &Memory) clone() Memory {
	return Memory{ address: value.address, bytes: value.bytes.clone() }
}

pub fn (value &Body) clone() Body {
	mut threads := []Thread{cap: value.threads.len}
	for item in value.threads { threads << item.clone() }
	mut frames := []Frame{cap: value.frames.len}
	for item in value.frames { frames << item.clone() }
	mut scopes := []Scope{cap: value.scopes.len}
	for item in value.scopes { scopes << item.clone() }
	mut variables := []Variable{cap: value.variables.len}
	for item in value.variables { variables << item.clone() }
	mut breakpoints := []Breakpoint{cap: value.breakpoints.len}
	for item in value.breakpoints { breakpoints << item.clone() }
	return Body{
		read_memory:             value.read_memory
		write_memory:            value.write_memory
		instruction_breakpoints: value.instruction_breakpoints
		data_breakpoints:        value.data_breakpoints
		stepping_granularity:    value.stepping_granularity
		set_variable:            value.set_variable
		configuration_done:      value.configuration_done
		unreadable_bytes:        value.unreadable_bytes
		bytes_written:           value.bytes_written
		thread:                  value.thread
		total_frames:            value.total_frames
		reference:               value.reference
		exit_code:               value.exit_code
		address:                 value.address.clone()
		data:                    value.data.clone()
		threads:                 threads
		frames:                  frames
		scopes:                  scopes
		variables:               variables
		breakpoints:             breakpoints
		data_id:                 if id := value.data_id { ?string(id.clone()) } else { none }
		access_types:            value.access_types.clone()
		result:                  value.result.clone()
		value:                   value.value.clone()
		description:             value.description.clone()
		reason:                  value.reason.clone()
		module:                  Module{ path: value.module.path.clone(), base: value.module.base.clone() }
		output:                  value.output.clone()
	}
}

pub fn (value &Message) clone() Message {
	return Message{
		seq:         value.seq
		kind:        value.kind.clone()
		command:     value.command.clone()
		event:       value.event.clone()
		request_seq: value.request_seq
		success:     value.success
		message:     value.message.clone()
		body:        value.body.clone()
	}
}
