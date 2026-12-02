// SPDX-License-Identifier: MIT
module debugger

import encoding.base64
import json2
import math
import os
import time

struct Adapter {
	config  Config
	cancel  chan bool
	updates chan Update
	wake    fn () = fn () {}
mut:
	process          &os.Process
	buffer           string
	stderr           string
	sequence         int
	responses        map[int]Message
	initialized      bool
	phase            Phase = .starting
	capabilities     Capabilities
	thread_id        i64
	frame_id         i64
	stop_id          u64
	event_generation u64
	stop_reason      string
	needs_capture    bool
	addresses        []u64
	run_to           ?u64
	exit_note        string
	image_base       ?u64
	memory_epoch     u64
	invalidated_stop u64
	completed_id     u64
}

pub fn adapter_path() !string {
	if path := os.find_abs_path_of_executable('lldb-dap') { return path }
	$if macos {
		result := os.exec(['/usr/bin/xcrun', '--find', 'lldb-dap'])
		path := result.output.trim_space()
		if result.exit_code == 0 && os.is_executable(path) { return path }
	}
	return error('Install LLDB with lldb-dap available on PATH.')
}

fn is_cancelled(cancel chan bool) bool {
	mut value := false
	return cancel.try_pop(mut value) != .not_ready
}

fn (dap &Adapter) publish(update Update) {
	// Persistent generations make overflow safe: losing a one-shot completion
	// or invalidation cannot leave controls busy or combine stale memory with
	// a later snapshot. Phase/capabilities/base also survive a dropped event.
	envelope := Update{
		phase:               dap.phase
		capabilities:        dap.capabilities
		image_base:          dap.image_base
		current_stop_id:     dap.stop_id
		memory_epoch:        dap.memory_epoch
		stop_id:             dap.invalidated_stop
		completed_id:        dap.completed_id
		complete:            update.complete
		ended:               update.ended
		address:             update.address
		bytes:               update.bytes.clone()
		snapshot:            if snapshot := update.snapshot {
			?Snapshot(snapshot.clone())
		} else {
			none
		}
		breakpoints:         update.breakpoints.clone()
		breakpoints_changed: update.breakpoints_changed
		watchpoints:         update.watchpoints.clone()
		watchpoints_changed: update.watchpoints_changed
		variables:           update.variables.clone()
		variables_reference: update.variables_reference
		invalidate_memory:   update.invalidate_memory
		result:              update.result.clone()
		note:                update.note.clone()
	}
	if dap.updates.try_push(envelope) != .success {
		// Never block shutdown while the UI is waiting for its worker. Preserve
		// completion and terminal messages even when intermediate stops overflow.
		mut old := Update{}
		dap.updates.try_pop(mut old)
		dap.updates.try_push(envelope)
	}
	dap.wake()
}

fn (mut dap Adapter) set_phase(phase Phase, note string) {
	dap.phase = phase
	dap.publish(Update{ phase: phase, note: note })
}

fn (mut dap Adapter) receive_event(message &Message) {
	match message.event {
		'initialized' { dap.initialized = true }
		'module' {
			info := &message.body.module
			matches := info.path != '' && (info.path == dap.config.module_path
				|| os.real_path(info.path) == os.real_path(dap.config.program))
			if matches {
				if address := parse_address(info.base.all_before(' - ')) {
					dap.image_base = address
					dap.publish(Update{ image_base: address })
				}
			}
		}
		'stopped' {
			dap.event_generation++
			dap.thread_id = message.body.thread
			dap.frame_id = 0
			dap.stop_id++
			dap.stop_reason = if message.body.description != '' {
				message.body.description
			} else {
				message.body.reason
			}
			dap.needs_capture = true
			dap.set_phase(.stopped, if dap.stop_reason != '' {
				'Stopped · ${dap.stop_reason}'
			} else {
				'Stopped'
			})
			// A stop remains controllable even when scope or stack collection
			// fails. The complete capture replaces this minimal stop record.
			dap.publish(Update{
				snapshot: Snapshot{
					stop_id:   dap.stop_id
					timestamp: time.now().unix_milli()
					reason:    dap.stop_reason.clone()
					thread_id: dap.thread_id
				}
			})
		}
		'continued' {
			dap.event_generation++
			dap.needs_capture = false
			dap.set_phase(.running, 'Running')
		}
		'invalidated' {
			if dap.phase == .stopped { dap.invalidate_memory() }
		}
		'thread' {
			if dap.phase == .stopped { dap.needs_capture = true }
		}
		'exited' { dap.exit_note = 'Process exited with status ${message.body.exit_code}.' }
		'terminated' {
			if dap.exit_note == '' { dap.exit_note = 'Debug session ended.' }
		}
		else {}
	}
}

fn (mut dap Adapter) poll() !bool {
	stderr := dap.process.stderr_read()
	if stderr != '' && dap.stderr.len < 2048 {
		dap.stderr += stderr[..math.min(stderr.len, 2048 - dap.stderr.len)]
	}
	chunk := dap.process.stdout_read()
	if dap.buffer.len + chunk.len > message_limit + 1028 {
		return error('Debugger input exceeded the message limit.')
	}
	dap.buffer += chunk
	message, consumed := parse_message(dap.buffer)!
	if consumed > 0 {
		dap.buffer = dap.buffer[consumed..].clone()
		match message.kind {
			'event' { dap.receive_event(&message) }
			'response' {
				if dap.responses.len >= 16 {
					return error('Too many unmatched debugger responses.')
				}
				dap.responses[message.request_seq] = message
			}
			'request' {
				// No terminal/debug-child capability is advertised. Reject reverse
				// requests explicitly so the adapter cannot hang waiting for a UI.
				dap.sequence++
				response := json2.encode({
					'seq':         json2.Any(dap.sequence)
					'type':        json2.Any('response')
					'request_seq': json2.Any(message.seq)
					'command':     json2.Any(message.command)
					'success':     json2.Any(false)
					'message':     json2.Any('This client does not support reverse requests.')
				})
				dap.process.stdin_write('Content-Length: ${response.len}\r\n\r\n${response}')
			}
			else {}
		}
		return true
	}
	if !dap.process.is_alive() {
		return error(if dap.stderr.trim_space() == '' {
			'LLDB disconnected.'
		} else {
			dap.stderr.trim_space()
		})
	}
	return false
}

fn (mut dap Adapter) send(command string, args map[string]json2.Any) int {
	dap.sequence++
	frame := json2.encode(WireRequest{ seq: dap.sequence, command: command, arguments: args })
	dap.process.stdin_write('Content-Length: ${frame.len}\r\n\r\n${frame}')
	return dap.sequence
}

fn (mut dap Adapter) wait_response(sequence int, command string, timeout time.Duration) !Message {
	clock := time.new_stopwatch()
	for clock.elapsed() < timeout {
		if command != 'disconnect' && is_cancelled(dap.cancel) {
			return error('Debug session ended.')
		}
		if response := dap.responses[sequence] {
			owned_response := response.clone()
			dap.responses.delete(sequence)
			return owned_response
		}
		if !dap.poll()! { time.sleep(5 * time.millisecond) }
	}
	return error('LLDB timed out on ${command}.')
}

fn (mut dap Adapter) request(command string, args map[string]json2.Any) !Message {
	sequence := dap.send(command, args)
	reply := dap.wait_response(sequence, command, 10 * time.second)!
	reply.check()!
	return reply
}

fn (mut dap Adapter) configure() ! {
	init := dap.request('initialize', {
		'adapterID':                json2.Any('decomp')
		'pathFormat':               json2.Any('path')
		'supportsVariableType':     json2.Any(true)
		'supportsMemoryReferences': json2.Any(true)
		'supportsVariablePaging':   json2.Any(true)
		'supportsInvalidatedEvent': json2.Any(true)
		'linesStartAt1':            json2.Any(true)
		'columnsStartAt1':          json2.Any(true)
	})!
	dap.capabilities = init.body.capabilities()
	dap.publish(Update{ capabilities: dap.capabilities })
	command, args := dap.config.request()!
	launch_sequence := dap.send(command, args)
	clock := time.new_stopwatch()
	for !dap.initialized {
		if is_cancelled(dap.cancel) { return error('Debug session ended.') }
		if clock.elapsed() > 30 * time.second {
			return error('LLDB timed out while initializing the target.')
		}
		if response := dap.responses[launch_sequence] { response.check()! }
		if !dap.poll()! { time.sleep(5 * time.millisecond) }
	}
	// DAP permits delaying the launch/attach response until configurationDone.
	if dap.capabilities.configuration_done { dap.request('configurationDone', {})! }
	launched := dap.wait_response(launch_sequence, command, 30 * time.second)!
	launched.check()!
	if dap.phase == .starting && dap.exit_note == '' {
		dap.set_phase(.running, 'Waiting for the first stop…')
	}
}

fn (dap &Adapter) require_stop(command &Command) ! {
	if dap.phase != .stopped { return error('Pause the process before this operation.') }
	if command.stop_id != dap.stop_id {
		return error('The process has changed stops. Refresh before retrying.')
	}
}

fn (mut dap Adapter) ensure_thread() ! {
	reply := dap.request('threads', {})!
	if reply.body.threads.len == 0 { return error('LLDB has not reported a process thread.') }
	if !reply.body.threads.any(it.id == dap.thread_id) { dap.thread_id = reply.body.threads[0].id }
}

fn (mut dap Adapter) variables(reference i64) ![]Variable {
	if reference <= 0 { return error('Select a variable container first.') }
	reply := dap.request('variables', {
		'variablesReference': json2.Any(reference)
		'start':              json2.Any(0)
		'count':              json2.Any(item_limit)
	})!
	return reply.body.variables[..math.min(item_limit, reply.body.variables.len)].clone()
}

fn (mut dap Adapter) capture() ! {
	if dap.phase != .stopped { return }
	stop := dap.stop_id
	dap.needs_capture = false
	thread_reply := dap.request('threads', {})!
	threads := thread_reply.body.threads[..math.min(item_limit, thread_reply.body.threads.len)].clone()
	if threads.len == 0 { return error('LLDB has not reported a process thread.') }
	if !threads.any(it.id == dap.thread_id) { dap.thread_id = threads[0].id }
	stack := dap.request('stackTrace', {
		'threadId':   json2.Any(dap.thread_id)
		'startFrame': json2.Any(0)
		'levels':     json2.Any(64)
	})!
	frames := stack.body.frames[..math.min(64, stack.body.frames.len)].clone()
	mut groups := []VariableGroup{}
	mut truncated := thread_reply.body.threads.len > item_limit || stack.body.total_frames > frames.len
	mut capture_bytes := json2.encode(&threads).len + json2.encode(&frames).len + 2048
	if capture_bytes > snapshot_bytes_limit {
		return error('The debugger stack and thread names exceed the snapshot limit.')
	}
	if frames.len > 0 {
		if !frames.any(it.id == dap.frame_id) { dap.frame_id = frames[0].id }
		scopes := dap.request('scopes', {
			'frameId': json2.Any(dap.frame_id)
		})!
		truncated = truncated || scopes.body.scopes.len > 16
		for scope in scopes.body.scopes[..math.min(16, scopes.body.scopes.len)] {
			if scope.expensive {
				group := VariableGroup{ name: '${scope.name} (expand to read)', reference: scope.reference }
				size := json2.encode(&group).len
				if capture_bytes + size <= snapshot_bytes_limit {
					groups << group
					capture_bytes += size
				} else {
					truncated = true
				}
				continue
			}
			values := dap.variables(scope.reference) or { continue }
			truncated = truncated || values.len == item_limit
			group := VariableGroup{ name: scope.name.clone(), reference: scope.reference, variables: values.clone() }
			group_bytes := json2.encode(&group).len
			if capture_bytes + group_bytes <= snapshot_bytes_limit {
				groups << group
				capture_bytes += group_bytes
			} else {
				truncated = true
			}
			// LLDB groups registers into banks (General Purpose, SIMD, etc.).
			if scope.hint == 'registers' || scope.name.to_lower().contains('register') {
				for bank in values[..math.min(8, values.len)] {
					if bank.reference <= 0 { continue }
					registers := dap.variables(bank.reference) or { continue }
					truncated = truncated || registers.len == item_limit
					register_group := VariableGroup{ name: '${scope.name} / ${bank.name}', reference: bank.reference, variables: registers }
					register_bytes := json2.encode(&register_group).len
					if capture_bytes + register_bytes <= snapshot_bytes_limit {
						groups << register_group
						capture_bytes += register_bytes
					} else {
						truncated = true
					}
				}
			}
		}
	}
	if dap.phase != .stopped || dap.stop_id != stop {
		return error('Process state changed while reading the snapshot.')
	}
	dap.publish(Update{
		snapshot: Snapshot{
			stop_id:   stop
			timestamp: time.now().unix_milli()
			reason:    dap.stop_reason.clone()
			thread_id: dap.thread_id
			frame_id:  dap.frame_id
			threads:   threads
			frames:    frames
			groups:    groups
			truncated: truncated
		}
	})
}

fn (mut dap Adapter) set_breakpoints(addresses []u64) ![]Breakpoint {
	if !dap.capabilities.instruction_breakpoints {
		return error('This adapter does not support instruction breakpoints.')
	}
	reply := dap.request('setInstructionBreakpoints', instruction_breakpoint_arguments(addresses)!)!
	if reply.body.breakpoints.len != addresses.len {
		return error('LLDB returned an incomplete breakpoint result.')
	}
	return reply.body.breakpoints.clone()
}

fn (mut dap Adapter) remove_run_to() ! {
	if dap.run_to == none { return }
	breakpoints := dap.set_breakpoints(dap.addresses.clone())!
	dap.run_to = none
	dap.publish(Update{ breakpoints: breakpoints, breakpoints_changed: true })
}

fn (mut dap Adapter) resume(command string, stop_id u64) ! {
	dap.ensure_thread()!
	dap.require_stop(&Command{ stop_id: stop_id })!
	mut args := {
		'threadId': json2.Any(dap.thread_id)
	}
	if command in ['stepIn', 'next'] {
		if !dap.capabilities.stepping_granularity {
			return error('This adapter cannot guarantee instruction stepping.')
		}
		args['granularity'] = json2.Any('instruction')
	}
	// Publish running before sending the request: a stopped event may arrive
	// before its response, and must not subsequently be overwritten.
	generation := dap.event_generation
	dap.set_phase(.running, 'Running')
	dap.request(command, args) or {
		if dap.phase == .running && dap.event_generation == generation {
			dap.set_phase(.stopped, err.msg())
		}
		return err
	}
}

fn (mut dap Adapter) invalidate_memory() {
	// Even an unsuccessful mutating request may have partially changed the
	// target. Never combine old memory reads with newly captured registers.
	dap.memory_epoch++
	dap.invalidated_stop = dap.stop_id
	dap.publish(Update{ invalidate_memory: true, stop_id: dap.stop_id })
	dap.needs_capture = true
}

fn (mut dap Adapter) run_command(command &Command) ! {
	if command.action != .pause { dap.require_stop(command)! }
	match command.action {
		.read {
			if !dap.capabilities.read_memory { return error('This adapter cannot read memory.') }
			if command.count < 1 || command.count > memory_limit || u64(command.count) > ~u64(0) - command.address {
				return error('Invalid memory read range.')
			}
			reply := dap.request('readMemory', {
				'memoryReference': json2.Any('0x${command.address:x}')
				'count':           json2.Any(command.count)
			})!
			dap.require_stop(command)!
			dap.publish(memory_reply(&reply, command)!)
		}
		.resume, .step_into, .step_over, .step_out {
			dap.remove_run_to()!
			dap.resume(match command.action {
				.step_into { 'stepIn' }
				.step_over { 'next' }
				.step_out { 'stepOut' }
				else { 'continue' }
			}, command.stop_id)!
		}
		.pause {
			if dap.phase != .running { return error('The process is not running.') }
			dap.ensure_thread()!
			if dap.phase != .running {
				return error('The process stopped before the pause request.')
			}
			dap.request('pause', {
				'threadId': json2.Any(dap.thread_id)
			})!
		}
		.refresh { dap.capture()! }
		.select_thread {
			threads := dap.request('threads', {})!
			dap.require_stop(command)!
			if !threads.body.threads.any(it.id == command.thread_id) {
				return error('The selected thread no longer exists.')
			}
			dap.thread_id = command.thread_id
			dap.frame_id = 0
			dap.capture()!
		}
		.select_frame {
			stack := dap.request('stackTrace', {
				'threadId':   json2.Any(dap.thread_id)
				'startFrame': json2.Any(0)
				'levels':     json2.Any(64)
			})!
			dap.require_stop(command)!
			if !stack.body.frames.any(it.id == command.frame_id) {
				return error('The selected frame is outside the captured stack.')
			}
			dap.frame_id = command.frame_id
			dap.capture()!
		}
		.breakpoints {
			dap.remove_run_to()!
			dap.require_stop(command)!
			breakpoints := dap.set_breakpoints(command.addresses.clone())!
			dap.addresses = command.addresses.clone()
			dap.publish(Update{ breakpoints: breakpoints, breakpoints_changed: true })
		}
		.run_to {
			dap.remove_run_to()!
			dap.require_stop(command)!
			mut addresses := dap.addresses.clone()
			if command.address !in addresses { addresses << command.address }
			breakpoints := dap.set_breakpoints(addresses.clone())!
			index := addresses.index(command.address)
			if index < 0 || !breakpoints[index].verified {
				dap.set_breakpoints(dap.addresses.clone())!
				return error('The run-to breakpoint could not be verified.')
			}
			dap.run_to = command.address
			dap.resume('continue', command.stop_id) or {
				dap.remove_run_to() or {}
				return err
			}
		}
		.watchpoints {
			if !dap.capabilities.data_breakpoints {
				return error('This adapter does not support data breakpoints.')
			}
			if command.watchpoints.len > 16 {
				return error('At most 16 watchpoints are supported.')
			}
			mut points := []json2.Any{}
			if command.watchpoints.len > 0 { dap.invalidate_memory() }
			for watch in command.watchpoints {
				if watch.expression == '' || watch.access !in ['read', 'write', 'readWrite'] {
					return error('Invalid watchpoint expression or access type.')
				}
				info := dap.request('dataBreakpointInfo', {
					'name':    json2.Any(watch.expression)
					'frameId': json2.Any(dap.frame_id)
				})!
				dap.require_stop(command)!
				id := info.body.data_id or { return error('LLDB cannot watch ${watch.expression}: ${info.body.description}') }
				if id == '' || (info.body.access_types.len > 0 && watch.access !in info.body.access_types) {
					return error('Unsupported watchpoint access type for ${watch.expression}.')
				}
				points << json2.Any({
					'dataId':     json2.Any(id)
					'accessType': json2.Any(watch.access)
				})
			}
			reply := dap.request('setDataBreakpoints', {
				'breakpoints': json2.Any(points)
			})!
			if reply.body.breakpoints.len != command.watchpoints.len {
				return error('LLDB returned an incomplete watchpoint result.')
			}
			dap.publish(Update{ watchpoints: reply.body.breakpoints.clone(), watchpoints_changed: true })
			for point in reply.body.breakpoints {
				if !point.verified { return error('Watchpoint not verified: ${point.message}') }
			}
			dap.publish(Update{ note: 'Installed ${command.watchpoints.len} watchpoints.' })
		}
		.variables {
			values := dap.variables(command.reference)!
			dap.require_stop(command)!
			dap.publish(Update{ variables: values, variables_reference: command.reference })
		}
		.evaluate {
			if command.expression == '' || command.expression.len > 16384 {
				return error('Enter an expression of at most 16384 bytes.')
			}
			dap.invalidate_memory()
			reply := dap.request('evaluate', {
				'expression': json2.Any(command.expression)
				'frameId':    json2.Any(dap.frame_id)
				'context':    json2.Any('repl')
			})!
			dap.publish(Update{ result: reply.body.result, variables_reference: reply.body.reference })
			dap.needs_capture = true
		}
		.set_variable {
			if !dap.capabilities.set_variable {
				return error('This adapter cannot edit variables.')
			}
			if command.reference <= 0 || command.name == '' || command.value == '' {
				return error('Choose a variable container, name and value.')
			}
			dap.invalidate_memory()
			reply := dap.request('setVariable', {
				'variablesReference': json2.Any(command.reference)
				'name':               json2.Any(command.name)
				'value':              json2.Any(command.value)
			})!
			dap.publish(Update{ result: '${command.name} = ${reply.body.value}' })
			dap.needs_capture = true
		}
		.write_memory {
			if !dap.capabilities.write_memory { return error('This adapter cannot write memory.') }
			if command.bytes.len == 0 || command.bytes.len > memory_limit || u64(command.bytes.len) > ~u64(0) - command.address {
				return error('Invalid memory write range.')
			}
			dap.invalidate_memory()
			reply := dap.request('writeMemory', {
				'memoryReference': json2.Any('0x${command.address:x}')
				'data':            json2.Any(base64.encode(command.bytes))
				'allowPartial':    json2.Any(false)
			})!
			if reply.body.bytes_written != command.bytes.len {
				return error('LLDB reported a partial memory write; reread the target before proceeding.')
			}
			dap.publish(Update{ note: 'Wrote ${reply.body.bytes_written} bytes.' })
			dap.needs_capture = true
		}
	}
}

pub fn memory_reply(reply &Message, command &Command) !Update {
	reply.check()!
	address := parse_address(reply.body.address) or { return error('Invalid memory reply address.') }
	bytes := base64.decode(reply.body.data)
	if base64.encode(bytes) != reply.body.data || address != command.address || bytes.len == 0 || bytes.len > command.count {
		return error('LLDB returned invalid bytes for the requested range.')
	}
	return Update{
		address: address
		bytes:   bytes
		note:    if bytes.len < command.count {
			'Read ${bytes.len} of ${command.count} bytes.'
		} else {
			'Read ${bytes.len} bytes.'
		}
	}
}

fn (mut dap Adapter) run(commands chan Command) ! {
	dap.configure()!
	for !is_cancelled(dap.cancel) && dap.exit_note == '' {
		dap.poll()!
		if dap.phase == .stopped && dap.needs_capture {
			dap.remove_run_to() or { dap.publish(Update{ note: err.msg() }) }
			dap.capture() or { dap.publish(Update{ note: err.msg() }) }
		}
		mut command := Command{}
		if commands.try_pop(mut command) == .success {
			dap.run_command(&command) or { dap.publish(Update{ note: err.msg() }) }
			if command.request_id > dap.completed_id { dap.completed_id = command.request_id }
			dap.publish(Update{ complete: true })
		}
		time.sleep(5 * time.millisecond)
	}
}

fn (mut dap Adapter) close() {
	if dap.process.is_alive() {
		sequence := dap.send('disconnect', dap.config.disconnect_arguments())
		dap.wait_response(sequence, 'disconnect', 1500 * time.millisecond) or {}
		if dap.process.is_alive() { dap.process.signal_kill() }
	}
	dap.process.wait()
	dap.process.close()
}

// One worker owns the DAP transport. Requests are serialized, responses are
// correlated by sequence, and spontaneous stop/continue events remain visible.
pub fn worker(config Config, commands chan Command, updates chan Update, cancel chan bool, wake fn ()) {
	config.validate() or {
		updates.try_push(Update{ ended: true, note: err.msg() })
		wake()
		return
	}
	adapter := if config.adapter != '' {
		config.adapter
	} else {
		adapter_path() or {
			updates.try_push(Update{ ended: true, note: err.msg() })
			wake()
			return
		}
	}
	mut process := os.new_process(adapter)
	process.set_args(config.adapter_args)
	process.set_redirect_stdio()
	process.create_no_window = true
	process.run()
	mut dap := Adapter{ process: process, config: config.clone(), cancel: cancel, updates: updates, wake: wake }
	if process.err != '' {
		dap.publish(Update{ ended: true, note: process.err })
		process.close()
		return
	}
	mut note := ''
	dap.run(commands) or { note = err.msg() }
	dap.close()
	dap.publish(Update{
		ended: true
		note:  if is_cancelled(cancel) {
			'Debug session ended.'
		} else if dap.exit_note != '' {
			dap.exit_note
		} else {
			note
		}
	})
}
