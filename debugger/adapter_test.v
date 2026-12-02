module debugger

import json2
import os
import time

struct TestReply {
	note        string
	result      string
	bytes       []u8
	snapshot    ?Snapshot
	breakpoints []Breakpoint
	invalidated bool
}

fn fake_config(log string, mode TargetMode) Config {
	python := os.find_abs_path_of_executable('python3') or {
		os.find_abs_path_of_executable('python') or { panic('Python is required for DAP integration tests.') }
	}
	return Config{
		program:      log
		adapter:      python
		adapter_args: [os.join_path(@VMODROOT, 'tests', 'fixtures', 'fake_lldb_dap.py')]
		mode:         mode
		pid:          123
	}
}

fn await_snapshot(updates chan Update, minimum u64, thread_id i64) !Snapshot {
	clock := time.new_stopwatch()
	for clock.elapsed() < 10 * time.second {
		mut update := Update{}
		if updates.try_pop(mut update) == .success {
			if update.ended { return error('Adapter ended before snapshot: ${update.note}') }
			if snapshot := update.snapshot {
				if snapshot.stop_id >= minimum && snapshot.frames.len > 0 && (thread_id == 0 || snapshot.thread_id == thread_id) {
					return snapshot
				}
			}
		} else {
			time.sleep(time.millisecond)
		}
	}
	return error('No debugger snapshot arrived.')
}

fn send_command(commands chan Command, updates chan Update, command Command) !TestReply {
	commands <- command
	clock := time.new_stopwatch()
	mut note := ''
	mut result := ''
	mut bytes := []u8{}
	mut snapshot := ?Snapshot(none)
	mut breakpoints := []Breakpoint{}
	mut invalidated := false
	for clock.elapsed() < 10 * time.second {
		mut update := Update{}
		if updates.try_pop(mut update) == .success {
			if update.ended { return error('Adapter ended during command: ${update.note}') }
			if update.note != '' { note = update.note }
			if update.result != '' { result = update.result }
			if update.bytes.len > 0 { bytes = update.bytes }
			if captured := update.snapshot { snapshot = captured }
			if update.breakpoints_changed { breakpoints = update.breakpoints }
			invalidated = invalidated || update.invalidate_memory
			if update.complete {
				return TestReply{ note: note, result: result, bytes: bytes, snapshot: snapshot, breakpoints: breakpoints, invalidated: invalidated }
			}
		} else {
			time.sleep(time.millisecond)
		}
	}
	return error('Debugger command timed out.')
}

fn test_adapter_initialization_execution_state_and_temporary_breakpoint_lifecycle() {
	dir := os.join_path(os.temp_dir(), 'decomp-dap-test-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	log := os.join_path(dir, 'requests.json')
	commands := chan Command{cap: 1}
	updates := chan Update{cap: 64}
	cancel := chan bool{}
	job := spawn worker(fake_config(log, .attach), commands, updates, cancel, fn () {})
	defer {
		cancel.close()
		job.wait()
	}
	initial := await_snapshot(updates, 1, 7) or { panic(err) }
	assert initial.frames.len == 2 && initial.frame_id == 701
	assert initial.groups.len == 3, json2.encode(&initial) + '\n' + (os.read_file(log) or { '' })
	assert initial.groups[2].variables[0].name == 'rax'
	points := send_command(commands, updates, Command{ action: .breakpoints, stop_id: 1, addresses: [u64(0x70000020)] }) or { panic(err) }
	assert points.breakpoints.len == 1 && points.breakpoints[0].verified
	read := send_command(commands, updates, Command{ action: .read, stop_id: 1, address: 0x70000100, count: 4 }) or { panic(err) }
	assert read.bytes == [u8(0), 1, 2, 3]
	written := send_command(commands, updates, Command{
		action:  .write_memory
		stop_id: 1
		address: 0x70000100
		bytes:   [
			u8(9),
			8,
		]
	}) or { panic(err) }
	assert written.invalidated
	changed := send_command(commands, updates, Command{ action: .read, stop_id: 1, address: 0x70000100, count: 4 }) or { panic(err) }
	assert changed.bytes == [u8(9), 8, 2, 3]
	send_command(commands, updates, Command{ action: .run_to, stop_id: 1, address: 0x70000040 }) or { panic(err) }
	second := await_snapshot(updates, 2, 7) or { panic(err) }
	assert second.stop_id == 2
	stale := send_command(commands, updates, Command{ action: .read, stop_id: 1, address: 0x70000100, count: 4 }) or { panic(err) }
	assert stale.note.contains('changed stops') && stale.bytes.len == 0
	send_command(commands, updates, Command{ action: .step_into, stop_id: 2 }) or { panic(err) }
	third := await_snapshot(updates, 3, 7) or { panic(err) }
	assert third.stop_id == 3
	selected := send_command(commands, updates, Command{ action: .select_thread, stop_id: 3, thread_id: 8 }) or { panic(err) }
	selected_snapshot := selected.snapshot or { panic('No snapshot for selected thread') }
	assert selected_snapshot.thread_id == 8 && selected_snapshot.frame_id == 801
	edited := send_command(commands, updates, Command{ action: .set_variable, stop_id: 3, reference: 100, name: 'counter', value: '5' }) or { panic(err) }
	assert edited.result == 'counter = 5' && edited.invalidated
	send_command(commands, updates, Command{ action: .watchpoints, stop_id: 3, watchpoints: [Watchpoint{ expression: '&counter', access: 'readWrite' }] }) or { panic(err) }
	optional_access := send_command(commands, updates, Command{ action: .watchpoints, stop_id: 3, watchpoints: [Watchpoint{ expression: '&no_access_hint', access: 'write' }] }) or { panic(err) }
	assert optional_access.note == 'Installed 1 watchpoints.'
	evaluated := send_command(commands, updates, Command{ action: .evaluate, stop_id: 3, expression: '3 + 3' }) or { panic(err) }
	assert evaluated.result == '6'
	assert evaluated.invalidated
	// The deferred shutdown is checked by the separate detach test below.
	requests := json2.decode[[]WireRequest](os.read_file(log) or { panic(err) }) or { panic(err) }
	steps := requests.filter(it.command == 'stepIn')
	assert steps.len == 1 && (steps[0].arguments['granularity'] or { panic('missing granularity') }).str() == 'instruction'
	sets := requests.filter(it.command == 'setInstructionBreakpoints')
	assert sets.len == 3
	assert json2.encode(sets[1].arguments).contains('0x70000040')
	assert !json2.encode(sets[2].arguments).contains('0x70000040')
	assert json2.encode(sets[2].arguments).contains('0x70000020')
	assert requests.filter(it.command == 'readMemory').len == 2
	infos := requests.filter(it.command == 'dataBreakpointInfo')
	assert infos.len == 2 && (infos[0].arguments['frameId'] or { panic('missing frameId') }).int() == 801
}

fn test_adapter_disconnect_detaches_an_attached_process() {
	dir := os.join_path(os.temp_dir(), 'decomp-dap-detach-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	log := os.join_path(dir, 'requests.json')
	commands := chan Command{cap: 1}
	updates := chan Update{cap: 64}
	cancel := chan bool{}
	job := spawn worker(fake_config(log, .attach), commands, updates, cancel, fn () {})
	await_snapshot(updates, 1, 7) or {
		cancel.close()
		job.wait()
		panic(err)
	}
	cancel.close()
	job.wait()
	requests := json2.decode[[]WireRequest](os.read_file(log) or { panic(err) }) or { panic(err) }
	last := requests.last()
	assert last.command == 'disconnect' && !(last.arguments['terminateDebuggee'] or { panic('missing terminateDebuggee') }).bool()
}

fn test_adapter_rechecks_stop_after_breakpoint_prerequisites() {
	for race in ['dataBreakpointInfo', 'setInstructionBreakpoints'] {
		dir := os.join_path(os.temp_dir(), 'decomp-dap-race-${os.getpid()}-${time.now().unix_nano()}')
		os.mkdir(dir) or { panic(err) }
		defer { os.rmdir_all(dir) or {} }
		log := os.join_path(dir, 'requests.json')
		base := fake_config(log, .attach)
		config := Config{
			program:      base.program.clone()
			adapter:      base.adapter.clone()
			adapter_args: [
				os.join_path(@VMODROOT, 'tests', 'fixtures', 'fake_lldb_dap.py'),
				'--race=${race}',
			]
			mode:         .attach
			pid:          123
		}
		commands := chan Command{cap: 1}
		updates := chan Update{cap: 64}
		cancel := chan bool{}
		job := spawn worker(config, commands, updates, cancel, fn () {})
		await_snapshot(updates, 1, 7) or {
			cancel.close()
			job.wait()
			panic(err)
		}
		command := if race == 'dataBreakpointInfo' {
			Command{ action: .watchpoints, stop_id: 1, watchpoints: [Watchpoint{ expression: '&counter' }] }
		} else {
			Command{ action: .run_to, stop_id: 1, address: 0x70000040 }
		}
		reply := send_command(commands, updates, command) or {
			cancel.close()
			job.wait()
			panic(err)
		}
		cancel.close()
		job.wait()
		assert reply.note.contains('changed stops')
		requests := json2.decode[[]WireRequest](os.read_file(log) or { panic(err) }) or { panic(err) }
		assert requests.filter(it.command == 'continue').len == 0
		assert requests.filter(it.command == 'setDataBreakpoints').len == 0
	}
}

fn test_bounded_update_queue_retains_invalidation_and_completion_generations() {
	updates := chan Update{cap: 1}
	mut dap := Adapter{
		process:      os.new_process('unused-test-process')
		updates:      updates
		phase:        .stopped
		stop_id:      5
		capabilities: Capabilities{ read_memory: true }
	}
	dap.invalidate_memory()
	dap.completed_id = 7
	dap.publish(Update{ complete: true })
	for _ in 0 .. 20 { dap.publish(Update{ note: 'A later state update' }) }
	mut latest := Update{}
	assert updates.try_pop(mut latest) == .success
	assert latest.memory_epoch == 1 && latest.stop_id == 5
	assert latest.completed_id == 7 && latest.current_stop_id == 5
	assert (latest.phase or { panic('missing phase') }) == .stopped
	assert (latest.capabilities or { panic('missing capabilities') }).read_memory
	assert !latest.invalidate_memory && !latest.complete
	assert latest.note == 'A later state update'
}
