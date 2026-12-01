module main

import encoding.base64
import json2
import math
import os
import strconv
import time
import ui2

const debug_message_limit = 8 * 1024 * 1024

struct DebugWireRequest {
	seq       int
	kind      string = 'request' @[json: 'type']
	command   string
	arguments map[string]json2.Any
}

struct DebugWireMessage {
	kind        string @[json: 'type']
	command     string
	event       string
	request_seq int
	success     bool
	message     string
	body        DebugWireBody
}

struct DebugWireBody {
	read_memory bool @[json: 'supportsReadMemoryRequest']
	address     string
	data        string
	thread      i64 @[json: 'threadId']
	threads     []DebugWireThread
	exit_code   int @[json: 'exitCode']
	description string
	reason      string
	module      DebugWireModule
}

struct DebugWireModule {
	path string
	base string @[json: 'addressRange']
}

struct DebugWireThread {
	id i64
}

struct DebugAdapter {
	path    string
	cancel  chan bool
	updates chan DebugMemoryUpdate
mut:
	process   &os.Process
	buffer    string
	stderr    string
	sequence  int
	phase     DebugMemoryPhase = .starting
	thread_id i64
	exit_note string
}

fn debug_adapter_path() !string {
	if path := os.find_abs_path_of_executable('lldb-dap') { return path }
	$if macos {
		result := os.exec(['/usr/bin/xcrun', '--find', 'lldb-dap'])
		path := result.output.trim_space()
		if result.exit_code == 0 && os.is_executable(path) { return path }
	}
	return error('Install LLDB with lldb-dap available on PATH.')
}

fn debug_parse_message(buffer string) !(DebugWireMessage, int) {
	separator := buffer.index('\r\n\r\n') or {
		if buffer.len > 1024 { return error('Invalid debugger message header.') }
		return DebugWireMessage{}, 0
	}
	if separator > 1024 { return error('Debugger message header is too long.') }
	mut length := 0
	for line in buffer[..separator].split('\r\n') {
		if line.starts_with('Content-Length:') {
			length = strconv.atoi(line.all_after(':').trim_space()) or {
				return error('Invalid debugger message length.')
			}
			break
		}
	}
	if length <= 0 || length > debug_message_limit {
		return error('Invalid debugger message length.')
	}
	start := separator + 4
	if buffer.len < start + length { return DebugWireMessage{}, 0 }
	message := json2.decode[DebugWireMessage](buffer[start..start + length]) or {
		return error('Invalid debugger message.')
	}
	if message.kind == '' { return error('Missing debugger message type.') }
	return message, start + length
}

fn (mut dap DebugAdapter) poll() !DebugWireMessage {
	stderr := dap.process.stderr_read()
	if stderr != '' && dap.stderr.len < 2048 {
		dap.stderr += stderr[..math.min(stderr.len, 2048 - dap.stderr.len)]
	}
	dap.buffer += dap.process.stdout_read()
	next, consumed := debug_parse_message(dap.buffer)!
	if consumed > 0 {
		dap.buffer = dap.buffer[consumed..].clone()
		return next
	}
	if !dap.process.is_alive() {
		message := if dap.stderr.trim_space() == '' {
			'LLDB disconnected.'
		} else {
			dap.stderr.trim_space()
		}
		return error(message)
	}
	return next
}

fn (dap &DebugAdapter) publish(update DebugMemoryUpdate) {
	if dap.updates.try_push(update) == .success { ui2.request_refresh() }
}

fn (mut dap DebugAdapter) set_phase(phase DebugMemoryPhase, note string) {
	dap.phase = phase
	dap.publish(DebugMemoryUpdate{ phase: phase, note: note })
}

fn (mut dap DebugAdapter) receive_event(message &DebugWireMessage) {
	match message.event {
		'module' {
			info := message.body.module
			if info.path != '' && os.real_path(info.path) == dap.path {
				if address := parse_memory_address(info.base.all_before(' - ')) {
					dap.publish(DebugMemoryUpdate{ image_base: address })
				}
			}
		}
		'stopped' {
			dap.thread_id = message.body.thread
			reason := if message.body.description != '' {
				message.body.description
			} else {
				message.body.reason
			}
			dap.set_phase(.stopped, if reason != '' { 'Stopped · ${reason}' } else { 'Stopped' })
		}
		'continued' { dap.set_phase(.running, 'Running') }
		'exited' { dap.exit_note = 'Process exited with status ${message.body.exit_code}.' }
		'terminated' {
			if dap.exit_note == '' { dap.exit_note = 'Debug session ended.' }
		}
		else {}
	}
}

fn (mut dap DebugAdapter) request(command string, args map[string]json2.Any, timeout time.Duration) !DebugWireMessage {
	dap.sequence++
	frame := json2.encode(DebugWireRequest{ seq: dap.sequence, command: command, arguments: args })
	dap.process.stdin_write('Content-Length: ${frame.len}\r\n\r\n${frame}')
	clock := time.new_stopwatch()
	for clock.elapsed() < timeout {
		if command != 'disconnect' && cancelled(dap.cancel) { return error('Debug session ended.') }
		message := dap.poll()!
		if message.kind != '' {
			if message.kind == 'event' { dap.receive_event(&message) }
			if message.kind == 'response' && message.request_seq == dap.sequence { return message }
		} else {
			time.sleep(10 * time.millisecond)
		}
	}
	return error('LLDB timed out on ${command}.')
}

fn (message &DebugWireMessage) check() ! {
	if !message.success {
		return error(if message.message == '' {
			'LLDB could not complete ${message.command}.'
		} else {
			message.message
		})
	}
}

fn (mut dap DebugAdapter) configure() ! {
	timeout := 20 * time.second
	init := dap.request('initialize', {
		'adapterID':  json2.Any('decomp')
		'pathFormat': json2.Any('path')
	}, timeout)!
	init.check()!
	if !init.body.read_memory {
		return error('This LLDB adapter does not support reading process memory.')
	}
	launch := dap.request('launch', {
		'program':     json2.Any(dap.path)
		'cwd':         json2.Any(os.dir(dap.path))
		'stopOnEntry': json2.Any(true)
		'disableASLR': json2.Any(false)
	}, timeout)!
	launch.check()!
	configured := dap.request('configurationDone', {}, timeout)!
	configured.check()!
	if dap.phase == .starting && dap.exit_note == '' {
		dap.set_phase(.running, 'Waiting for the first stop…')
	}
}

fn (mut dap DebugAdapter) run_command(command DebugMemoryCommand) ! {
	timeout := 5 * time.second
	match command.action {
		.read {
			if dap.phase != .stopped {
				dap.publish(DebugMemoryUpdate{ complete: true, note: 'Pause the process before reading memory.' })
				return
			}
			reply := dap.request('readMemory', {
				'memoryReference': json2.Any('0x${command.address:x}')
				'count':           json2.Any(command.count)
			}, timeout)!
			result := debug_memory_reply(&reply, command) or {
				dap.publish(DebugMemoryUpdate{ complete: true, note: err.msg() })
				return
			}
			dap.publish(result)
		}
		.resume, .pause {
			if dap.thread_id == 0 {
				threads := dap.request('threads', {}, timeout)!
				if !threads.success || threads.body.threads.len == 0 {
					dap.publish(DebugMemoryUpdate{ complete: true, note: 'LLDB has not reported a process thread.' })
					return
				}
				dap.thread_id = threads.body.threads[0].id
			}
			resume := command.action == .resume
			prior := dap.phase
			if resume { dap.set_phase(.running, 'Continuing…') }
			reply := dap.request(if resume { 'continue' } else { 'pause' },
				{
					'threadId': json2.Any(dap.thread_id)
				}, timeout)!
			reply.check() or {
				dap.set_phase(prior, err.msg())
				dap.publish(DebugMemoryUpdate{ complete: true })
				return
			}
			dap.publish(DebugMemoryUpdate{ complete: true })
		}
	}
}

fn debug_memory_reply(reply &DebugWireMessage, command DebugMemoryCommand) !DebugMemoryUpdate {
	reply.check()!
	address := parse_memory_address(reply.body.address) or { return error('Invalid memory reply address.') }
	bytes := base64.decode(reply.body.data)
	if address != command.address || bytes.len == 0 || bytes.len > command.count {
		return error('LLDB returned no bytes for the requested range.')
	}
	return DebugMemoryUpdate{
		complete: true
		address:  address
		bytes:    bytes
		note:     if bytes.len < command.count {
			'Read ${bytes.len} of ${command.count} bytes.'
		} else {
			'Read ${bytes.len} bytes.'
		}
	}
}

fn (mut dap DebugAdapter) run(commands chan DebugMemoryCommand) ! {
	dap.configure()!
	for !cancelled(dap.cancel) && dap.exit_note == '' {
		message := dap.poll()!
		if message.kind == 'event' { dap.receive_event(&message) }
		mut command := DebugMemoryCommand{}
		if commands.try_pop(mut command) == .success { dap.run_command(command)! }
		time.sleep(10 * time.millisecond)
	}
}

fn (mut dap DebugAdapter) close() {
	if dap.process.is_alive() {
		dap.request('disconnect', {
			'terminateDebuggee': json2.Any(true)
		}, 1500 * time.millisecond) or {}
		if dap.process.is_alive() { dap.process.signal_kill() }
	}
	dap.process.wait()
	dap.process.close()
}

fn debug_memory_worker(path string, commands chan DebugMemoryCommand, updates chan DebugMemoryUpdate, cancel chan bool) {
	adapter := debug_adapter_path() or {
		updates <- DebugMemoryUpdate{ ended: true, note: err.msg() }
		ui2.request_refresh()
		return
	}
	mut process := os.new_process(adapter)
	process.set_redirect_stdio()
	process.create_no_window = true
	process.run()
	mut dap := DebugAdapter{ process: process, path: os.real_path(path), cancel: cancel, updates: updates }
	if process.err != '' {
		dap.publish(DebugMemoryUpdate{ ended: true, note: process.err })
		process.close()
		return
	}
	mut note := ''
	dap.run(commands) or { note = err.msg() }
	dap.close()
	dap.publish(DebugMemoryUpdate{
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
