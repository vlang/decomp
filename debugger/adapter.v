// SPDX-License-Identifier: MIT
module debugger

import json2
import math
import os
import strconv
import time

struct Adapter {
	options StartOptions
	cancel  chan bool
	updates chan Update
	notify  fn () = fn () {}
mut:
	process               &os.Process
	buffer                string
	stderr                string
	sequence              int
	phase                 Phase = .starting
	thread_id             i64
	frame_id              i64 = -1
	exit_note             string
	initialized           bool
	capabilities          Capabilities
	replies               map[int]string
	needs_snapshot        bool
	stop_generation       u64
	state_generation      u64
	snapshot_generation   u64
	stop_reason           string
	breakpoints           []u64
	breakpoint_state      []StopPoint
	breakpoints_uncertain bool
	watchpoints           []Watchpoint
	watchpoint_state      []StopPoint
	watchpoints_uncertain bool
	temporary_stop        ?u64
	last_snapshot         Snapshot
	image_module          string
	image_ambiguous       bool
}

fn cancelled(cancel chan bool) bool {
	mut unused := false
	return cancel.try_pop(mut unused) == .closed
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

fn (mut dap Adapter) poll() !WireMessage {
	stderr := dap.process.stderr_read()
	if stderr != '' && dap.stderr.len < 2048 {
		dap.stderr += stderr[..math.min(stderr.len, 2048 - dap.stderr.len)]
	}
	dap.buffer += dap.process.stdout_read()
	if dap.buffer.len > 2 * message_limit {
		return error('Debugger output exceeded the message buffer limit.')
	}
	next, consumed := parse_message(dap.buffer)!
	if consumed > 0 {
		dap.buffer = dap.buffer[consumed..].clone()
		return next
	}
	if !dap.process.is_alive() {
		return error(if dap.stderr.trim_space() == '' {
			'LLDB disconnected.'
		} else {
			dap.stderr.trim_space()
		})
	}
	return next
}

fn (dap &Adapter) publish(update Update) {
	if dap.updates.try_push(update) != .success {
		// Keep the worker cancellable while the window is closing or not drawing.
		// In particular, a full queue must never discard the terminal update.
		mut oldest := Update{}
		dap.updates.try_pop(mut oldest)
		dap.updates.try_push(update)
	}
	dap.notify()
}

fn (mut dap Adapter) set_phase(phase Phase, note string) {
	dap.phase = phase
	dap.publish(Update{ phase: phase, note: note })
}

fn (mut dap Adapter) receive_event(message &WireMessage) {
	match message.event {
		'initialized' { dap.initialized = true }
		'module' {
			info := &message.body.module
			identity := module_identity(info.id)
			if message.body.reason == 'removed' {
				if identity != '' && identity == dap.image_module {
					dap.state_generation++
					dap.image_module = ''
					dap.snapshot_generation = 0
					dap.publish(Update{ mapping_changed: true })
				}
				return
			}
			local_match := info.path != '' && os.real_path(info.path) == os.real_path(dap.options.path)
			remote_match := dap.options.mode == .remote && dap.options.module_path != '' && info.path == dap.options.module_path
			if local_match || remote_match {
				dap.state_generation++
				if dap.image_ambiguous || (dap.image_module != '' && identity != '' && identity != dap.image_module) {
					dap.image_ambiguous = true
					dap.image_module = ''
					dap.snapshot_generation = 0
					dap.publish(Update{ mapping_changed: true, note: 'Multiple loaded modules match the executable path; static correlation is disabled for this session.' })
					return
				}
				dap.image_module = identity
				dap.snapshot_generation = 0
				if address := strconv.parse_uint(info.base.all_before(' - '), 0, 64) {
					dap.publish(Update{ image_base: address, mapping_changed: true })
				} else {
					dap.publish(Update{ mapping_changed: true })
				}
				if dap.phase == .stopped { dap.needs_snapshot = true }
			}
		}
		'stopped' {
			dap.thread_id = message.body.thread
			dap.frame_id = -1
			dap.stop_reason = if message.body.description != '' {
				message.body.description
			} else {
				message.body.reason
			}
			dap.stop_generation++
			dap.state_generation++
			dap.needs_snapshot = true
			dap.set_phase(.stopped, if dap.stop_reason != '' {
				'Stopped · ${dap.stop_reason}'
			} else {
				'Stopped'
			})
		}
		'continued' {
			dap.state_generation++
			dap.needs_snapshot = false
			dap.set_phase(.running, 'Running')
		}
		'exited' { dap.exit_note = 'Process exited with status ${message.body.exit_code}.' }
		'terminated' {
			if dap.exit_note == '' { dap.exit_note = 'Debug session ended.' }
		}
		else {}
	}
}

fn (mut dap Adapter) send_request(command string, args map[string]json2.Any) int {
	dap.sequence++
	frame := json2.encode(WireRequest{ seq: dap.sequence, command: command, arguments: args })
	dap.process.stdin_write('Content-Length: ${frame.len}\r\n\r\n${frame}')
	return dap.sequence
}

fn (mut dap Adapter) handle_message(message &WireMessage) ! {
	if message.kind == 'event' { dap.receive_event(message) }
	if message.kind == 'response' {
		if dap.replies.len >= 32 { return error('Too many unexpected debugger responses.') }
		// Own pending data independently of the temporary decoded message. This
		// path is mainly used when startup responds before configurationDone.
		dap.replies[message.request_seq] = json2.encode(*message)
	}
	if message.kind == 'request' {
		return error('LLDB requested an unsupported client operation: ${message.command}.')
	}
}

fn (mut dap Adapter) wait_response(sequence int, timeout time.Duration, disconnect bool) !WireMessage {
	clock := time.new_stopwatch()
	for clock.elapsed() < timeout {
		if !disconnect && cancelled(dap.cancel) { return error('Debug session ended.') }
		if encoded := dap.replies[sequence] {
			reply := json2.decode[WireMessage](encoded)!
			dap.replies.delete(sequence)
			return reply
		}
		message := dap.poll()!
		if message.kind == 'response' && message.request_seq == sequence { return message }
		if message.kind != '' {
			dap.handle_message(&message)!
		} else {
			time.sleep(10 * time.millisecond)
		}
	}
	return error('LLDB timed out waiting for request ${sequence}.')
}

fn (mut dap Adapter) request(command string, args map[string]json2.Any, timeout time.Duration) !WireMessage {
	sequence := dap.send_request(command, args)
	return dap.wait_response(sequence, timeout, command == 'disconnect')
}

fn start_arguments(options &StartOptions) map[string]json2.Any {
	mut args := {
		'program':     json2.Any(options.path)
		'stopOnEntry': json2.Any(true)
	}
	match options.mode {
		.launch {
			args['cwd'] = os.dir(options.path)
			args['disableASLR'] = false
		}
		.attach { args['pid'] = options.pid }
		.remote {
			args['gdb-remote-host'] = options.remote_host
			args['gdb-remote-port'] = options.remote_port
		}
	}
	return args
}

fn (mut dap Adapter) configure() ! {
	dap.options.validate()!
	timeout := 20 * time.second
	init := dap.request('initialize', {
		'adapterID':                json2.Any('lldb')
		'clientName':               json2.Any('Decomp')
		'pathFormat':               json2.Any('path')
		'supportsVariableType':     json2.Any(true)
		'supportsVariablePaging':   json2.Any(true)
		'supportsMemoryReferences': json2.Any(true)
	}, timeout)!
	init.check()!
	dap.capabilities = init.body.Capabilities
	dap.publish(Update{ capabilities: dap.capabilities })
	// DAP adapters may defer launch/attach's response until configurationDone.
	// Send the start request, wait for initialized, then finish configuration.
	sequence := dap.send_request(if dap.options.mode == .launch { 'launch' } else { 'attach' }, start_arguments(&dap.options))
	clock := time.new_stopwatch()
	for !dap.initialized && clock.elapsed() < timeout {
		if cancelled(dap.cancel) { return error('Debug session ended.') }
		message := dap.poll()!
		if message.kind != '' {
			dap.handle_message(&message)!
		} else {
			time.sleep(10 * time.millisecond)
		}
		if encoded := dap.replies[sequence] {
			response := json2.decode[WireMessage](encoded)!
			response.check()!
		}
	}
	if !dap.initialized { return error('LLDB did not initialize the target.') }
	if dap.capabilities.configuration_done {
		done := dap.request('configurationDone', {}, timeout)!
		done.check()!
	}
	started := dap.wait_response(sequence, timeout, false)!
	started.check()!
	if dap.phase == .starting && dap.exit_note == '' {
		dap.set_phase(.running, 'Waiting for the first stop…')
	}
}

fn (mut dap Adapter) ensure_thread() ! {
	if dap.thread_id != 0 { return }
	threads := dap.request('threads', {}, 5 * time.second)!
	threads.check()!
	if threads.body.threads.len == 0 { return error('LLDB has not reported a process thread.') }
	dap.thread_id = threads.body.threads[0].id
}

fn (mut dap Adapter) execute_control(action Action) ! {
	if action != .pause && (dap.breakpoints_uncertain || dap.watchpoints_uncertain) {
		return error('Breakpoint configuration is unconfirmed; Clear stops before continuing or stepping.')
	}
	dap.ensure_thread()!
	if action == .pause {
		if dap.phase !in [.running, .unknown] { return error('The process is not running.') }
	} else if dap.phase != .stopped {
		return error('Pause the process before continuing or stepping.')
	}
	if action in [.step_in, .step_over] && !dap.capabilities.stepping_granularity {
		return error('This adapter does not support instruction stepping.')
	}
	command := match action {
		.pause { 'pause' }
		.step_in { 'stepIn' }
		.step_over { 'next' }
		.step_out { 'stepOut' }
		else { 'continue' }
	}
	mut args := {
		'threadId': json2.Any(dap.thread_id)
	}
	if action in [.step_in, .step_over] { args['granularity'] = 'instruction' }
	generation := dap.state_generation
	if action != .pause { dap.set_phase(.running, 'Running…') }
	reply := dap.request(command, args, 5 * time.second) or {
		return error(dap.control_failure(generation, err.msg()))
	}
	reply.check() or {
		return error(dap.control_failure(generation, err.msg()))
	}
	dap.publish(Update{ complete: true })
}

fn (mut dap Adapter) control_failure(generation u64, message string) string {
	// Control requests are mutations, not transactions. A timeout or error is
	// not evidence that the process rolled back to the state before the request.
	if dap.state_generation == generation && dap.exit_note == '' {
		note := 'Execution state is unconfirmed; Pause or end the session. ${message}'
		dap.set_phase(.unknown, note)
		return note
	}
	return message
}

fn (mut dap Adapter) run_command(command &Command) ! {
	if command.action in [.resume, .pause, .step_in, .step_over, .step_out] {
		dap.execute_control(command.action)!
		return
	}
	if dap.phase != .stopped {
		return error('Pause the process before inspecting or changing stops.')
	}
	match command.action {
		.read {
			if !dap.capabilities.read_memory {
				return error('This LLDB adapter does not support reading memory.')
			}
			validate_memory(command.address, command.count)!
			generation := dap.stop_generation
			state_generation := dap.state_generation
			reply := dap.request('readMemory', {
				'memoryReference': json2.Any('0x${command.address:x}')
				'count':           json2.Any(command.count)
			}, 5 * time.second)!
			if dap.phase != .stopped || dap.stop_generation != generation || dap.state_generation != state_generation {
				return error('Process state changed during the memory read; the stale response was discarded.')
			}
			snapshot := if dap.snapshot_generation == generation && generation != 0 {
				dap.last_snapshot.clone()
			} else {
				Snapshot{ recorded_at: time.utc().format_ss(), reason: dap.stop_reason, thread_id: dap.thread_id, image_module: dap.image_module, note: 'Thread and register state were unavailable for this memory capture.' }
			}
			result := memory_reply(&reply, command)!
			dap.publish(Update{ ...result, memory_snapshot: snapshot })
		}
		.inspect {
			if command.thread_id < 0 || command.frame_id < -1 {
				return error('Invalid thread or frame ID.')
			}
			if command.thread_id > 0 { dap.thread_id = command.thread_id }
			dap.frame_id = command.frame_id
			dap.capture_snapshot()!
			dap.publish(Update{ complete: true })
		}
		.variables {
			if command.reference <= 0 {
				return error('Enter a positive variables reference from the state view.')
			}
			generation := dap.stop_generation
			state_generation := dap.state_generation
			if dap.snapshot_generation != generation || generation == 0 {
				return error('Inspect this stop before expanding child values.')
			}
			group := dap.read_variables('Children of ${command.reference}', command.reference)!
			if dap.phase != .stopped || dap.stop_generation != generation || dap.state_generation != state_generation {
				return error('Process state changed while reading child values; the stale response was discarded.')
			}
			mut groups := dap.last_snapshot.groups.clone()
			if groups.len >= 32 { groups = groups[..31].clone() }
			groups << group
			dap.last_snapshot = Snapshot{ ...dap.last_snapshot, groups: groups }
			dap.publish(Update{ snapshot: dap.last_snapshot.clone(), complete: true })
		}
		.breakpoint { dap.toggle_breakpoint(command.address)! }
		.watchpoint { dap.add_watchpoint(command)! }
		.clear_breakpoints { dap.clear_stops()! }
		.run_to { dap.run_to(command.address)! }
		else {}
	}
}

fn (mut dap Adapter) run(commands chan Command) ! {
	dap.configure()!
	for !cancelled(dap.cancel) && dap.exit_note == '' {
		message := dap.poll()!
		if message.kind != '' { dap.handle_message(&message)! }
		if dap.needs_snapshot && dap.phase == .stopped {
			dap.needs_snapshot = false
			if _ := dap.temporary_stop {
				dap.remove_temporary_stop() or { dap.publish(Update{ note: 'Could not remove the run-to breakpoint: ${err.msg()}' }) }
			}
			dap.capture_snapshot() or { dap.publish(Update{ note: err.msg() }) }
		}
		mut command := Command{}
		if commands.try_pop(mut command) == .success {
			dap.run_command(&command) or { dap.publish(Update{ complete: true, note: err.msg() }) }
		}
		time.sleep(10 * time.millisecond)
	}
}

fn (mut dap Adapter) close() {
	if dap.process.is_alive() {
		dap.request('disconnect', {
			// A user-owned attached process must survive ending our session.
			'terminateDebuggee': json2.Any(dap.options.mode == .launch)
		}, 1500 * time.millisecond) or {}
		if dap.process.is_alive() { dap.process.signal_kill() }
	}
	dap.process.wait()
	dap.process.close()
}

// Run in a worker. Closing cancel requests disconnect; updates are bounded and
// notify is a frontend wakeup callback, never called with application state.
pub fn run(options StartOptions, commands chan Command, updates chan Update, cancel chan bool, notify fn ()) {
	options.validate() or {
		updates <- Update{ ended: true, note: err.msg() }
		notify()
		return
	}
	path := adapter_path() or {
		updates <- Update{ ended: true, note: err.msg() }
		notify()
		return
	}
	mut process := os.new_process(path)
	process.set_redirect_stdio()
	process.create_no_window = true
	process.run()
	mut dap := Adapter{ process: process, options: options, cancel: cancel, updates: updates, notify: notify }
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
		note:  if cancelled(cancel) {
			'Debug session ended.'
		} else if dap.exit_note != '' {
			dap.exit_note
		} else {
			note
		}
	})
}
