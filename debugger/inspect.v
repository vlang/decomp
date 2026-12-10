// SPDX-License-Identifier: MIT
module debugger

import json2
import time

fn (mut dap Adapter) read_variables(name string, reference i64) !VariableGroup {
	reply := dap.request('variables', {
		'variablesReference': json2.Any(reference)
		'start':              json2.Any(0)
		'count':              json2.Any(256)
	}, 5 * time.second)!
	reply.check()!
	return VariableGroup{
		name:      name
		reference: reference
		variables: if reply.body.variables.len > 256 {
			reply.body.variables[..256].clone()
		} else {
			reply.body.variables.clone()
		}
		note:      if reply.body.variables.len >= 256 {
			'First 256 variables; further values are omitted.'
		} else {
			''
		}
	}
}

fn (mut dap Adapter) capture_snapshot() ! {
	if dap.phase != .stopped { return error('Pause the process to inspect its state.') }
	generation := dap.stop_generation
	state_generation := dap.state_generation
	threads := dap.request('threads', {}, 5 * time.second)!
	threads.check()!
	if threads.body.threads.len == 0 { return error('LLDB has no stopped threads.') }
	if dap.thread_id <= 0 {
		dap.thread_id = threads.body.threads[0].id
	} else if !threads.body.threads.any(it.id == dap.thread_id) {
		return error('The selected thread is no longer available; choose a thread from the next stop.')
	}
	stack := dap.request('stackTrace', {
		'threadId':   json2.Any(dap.thread_id)
		'startFrame': json2.Any(0)
		'levels':     json2.Any(128)
	}, 5 * time.second)!
	stack.check()!
	frames := if stack.body.frames.len > 128 {
		stack.body.frames[..128].clone()
	} else {
		stack.body.frames.clone()
	}
	mut groups := []VariableGroup{}
	mut note := if frames.len == 128 { 'First 128 stack frames are shown.' } else { '' }
	if frames.len > 0 {
		if dap.frame_id < 0 {
			dap.frame_id = frames[0].id
		} else if !frames.any(it.id == dap.frame_id) {
			return error('The selected frame does not belong to this thread; clear the frame ID to select its top frame.')
		}
		scopes := dap.request('scopes', {
			'frameId': json2.Any(dap.frame_id)
		}, 5 * time.second)!
		scopes.check()!
		for scope in scopes.body.scopes {
			if groups.len >= 16 {
				note += ' Scope display is limited to 16 groups.'
				break
			}
			if scope.reference <= 0 { continue }
			group := dap.read_variables(scope.name, scope.reference) or {
				groups << VariableGroup{ name: scope.name, reference: scope.reference, note: err.msg() }
				continue
			}
			groups << group.clone()
			// LLDB exposes register banks as children of its Registers scope.
			if scope.hint == 'registers' || scope.name.to_lower().contains('register') {
				for bank in group.variables {
					if groups.len >= 16 { break }
					if bank.reference > 0 {
						registers := dap.read_variables('${scope.name} / ${bank.name}', bank.reference) or { continue }
						groups << registers
					}
				}
			}
		}
	}
	if dap.phase != .stopped || dap.stop_generation != generation || dap.state_generation != state_generation {
		return error('Process state changed while the snapshot was being read; inspect again at the next stop.')
	}
	dap.last_snapshot = Snapshot{
		recorded_at:  time.utc().format_ss()
		reason:       dap.stop_reason
		thread_id:    dap.thread_id
		frame_id:     dap.frame_id
		threads:      if threads.body.threads.len > 256 {
			threads.body.threads[..256].clone()
		} else {
			threads.body.threads.clone()
		}
		frames:       frames
		groups:       groups
		note:         note
		image_module: dap.image_module
	}
	dap.snapshot_generation = generation
	dap.publish(Update{ snapshot: dap.last_snapshot.clone() })
}
