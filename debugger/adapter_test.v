// SPDX-License-Identifier: MIT
module debugger

import json2
import os
import rand
import time

fn settle_stop(mut dap Adapter) ! {
	clock := time.new_stopwatch()
	for clock.elapsed() < 2 * time.second {
		if dap.phase == .stopped { return }
		message := dap.poll()!
		if message.kind != '' { dap.handle_message(&message)! }
		time.sleep(time.millisecond)
	}
	return error('Mock debugger did not stop.')
}

fn test_mock_adapter_handshake_controls_state_and_detach() {
	python := os.find_abs_path_of_executable('python3') or { panic('python3 is required for the DAP transport regression') }
	dir := os.join_path(os.temp_dir(), 'decomp-dap-${rand.uuid_v4()}')
	os.mkdir_all(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	log := os.join_path(dir, 'requests.jsonl')
	mut process := os.new_process(python)
	process.set_args([
		os.join_path(@VMODROOT, 'debugger', 'testdata', 'mock_adapter.py'),
		log.clone(),
	])
	process.set_redirect_stdio()
	process.run()
	mut dap := Adapter{
		process: process
		options: StartOptions{ path: '/fake/program', mode: .attach, pid: 77 }
		updates: chan Update{cap: 32}
		cancel:  chan bool{}
	}
	defer { dap.close() }
	dap.configure() or { panic(err) }
	settle_stop(mut dap) or { panic(err) }
	assert dap.capabilities.instruction_breakpoints && dap.capabilities.data_breakpoint_bytes
	dap.capture_snapshot() or { panic(err) }
	assert dap.last_snapshot.thread_id == 17
	assert dap.last_snapshot.frames[0].instruction_pointer == '0x5010'
	assert dap.last_snapshot.groups.any(it.name == 'Registers / General Purpose Registers')
	assert dap.last_snapshot.groups[0].variables[0].name == 'counter'
	dap.run_command(&Command{ action: .inspect, thread_id: 23 }) or { panic(err) }
	assert dap.last_snapshot.thread_id == 23 && dap.last_snapshot.frame_id == 123
	dap.run_command(&Command{ action: .step_over }) or { panic(err) }
	settle_stop(mut dap) or { panic(err) }
	dap.run_command(&Command{ action: .breakpoint, address: 0x5010 }) or { panic(err) }
	assert dap.breakpoints == [u64(0x5010)] && dap.breakpoint_state[0].verified
	dap.run_command(&Command{ action: .watchpoint, address: 0x7000, count: 4, access: 'readWrite' }) or { panic(err) }
	assert dap.watchpoint_state[0].verified && dap.watchpoint_state[0].watch
	if _ := dap.run_to(0xbad) { panic('Unverified run-to breakpoint resumed the process') }
	assert dap.phase == .stopped && dap.breakpoints == [u64(0x5010)]
	dap.run_to(0x5020) or { panic(err) }
	settle_stop(mut dap) or { panic(err) }
	assert dap.temporary_stop or { panic('Missing run-to marker') } == 0x5020
	// This is the same cleanup performed by the resident event loop at any stop.
	dap.temporary_stop = none
	dap.restore_instruction_stops() or { panic(err) }
	assert dap.breakpoint_state.len == 1 && dap.breakpoint_state[0].address == 0x5010
	dap.clear_stops() or { panic(err) }
	assert dap.breakpoints.len == 0 && dap.watchpoints.len == 0
	if _ := dap.run_to(0xcafe) { panic('Incomplete breakpoint response was accepted') }
	assert dap.breakpoints_uncertain
	assert dap.temporary_stop or { panic('Unconfirmed installation lost its cleanup intent') } == 0xcafe
	if _ := dap.execute_control(.resume) { panic('Execution resumed with unconfirmed breakpoints') }
	dap.clear_stops() or { panic(err) }
	assert !dap.breakpoints_uncertain && dap.temporary_stop == none
	if _ := dap.add_watchpoint(&Command{ address: 0xcafe, count: 4 }) {
		panic('Incomplete watchpoint response was accepted')
	}
	assert dap.watchpoints_uncertain
	if _ := dap.execute_control(.step_over) {
		panic('Execution stepped with unconfirmed watchpoints')
	}
	dap.clear_stops() or { panic(err) }
	assert !dap.watchpoints_uncertain
	dap.request('disconnect', {
		'terminateDebuggee': json2.Any(false)
	}, time.second) or { panic(err) }
	requests := os.read_lines(log) or { panic(err) }
	mut names := []string{}
	mut step_seen := false
	mut detached := false
	for line in requests {
		record := json2.decode[WireRequest](line) or { panic(err) }
		names << record.command
		if record.command == 'next' {
			assert record.arguments['granularity']!.str() == 'instruction'
			assert record.arguments['threadId']!.i64() == 23
			step_seen = true
		}
		if record.command == 'disconnect' {
			detached = !record.arguments['terminateDebuggee']!.bool()
		}
	}
	assert names[..3] == ['initialize', 'attach', 'configurationDone']
	assert step_seen && detached
}

fn test_unsupported_adapter_actions_do_not_send_requests() {
	mut dap := Adapter{ process: unsafe { nil }, phase: .stopped, thread_id: 1 }
	if _ := dap.run_command(&Command{ action: .read, address: 1, count: 1 }) {
		panic('Missing read capability accepted')
	}
	if _ := dap.run_command(&Command{ action: .step_in }) {
		panic('Missing instruction-step capability accepted')
	}
	if _ := dap.run_command(&Command{ action: .breakpoint, address: 1 }) {
		panic('Missing breakpoint capability accepted')
	}
	if _ := dap.run_command(&Command{ action: .watchpoint, address: 1, count: 1 }) {
		panic('Missing address-watch capability accepted')
	}
}

fn test_worker_rejects_invalid_target_without_launching_an_adapter() {
	commands := chan Command{cap: 1}
	updates := chan Update{cap: 1}
	cancel := chan bool{}
	run(StartOptions{}, commands, updates, cancel, fn () {})
	update := <-updates
	assert update.ended && update.note.contains('executable image')
}

fn test_control_errors_preserve_authoritative_events_and_stale_reads_are_discarded() {
	python := os.find_abs_path_of_executable('python3') or { panic(err) }
	dir := os.join_path(os.temp_dir(), 'decomp-dap-races-${rand.uuid_v4()}')
	os.mkdir_all(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	mut process := os.new_process(python)
	process.set_args([
		os.join_path(@VMODROOT, 'debugger', 'testdata', 'mock_adapter.py'),
		os.join_path(dir, 'requests.jsonl'),
		'races',
	])
	process.set_redirect_stdio()
	process.run()
	mut dap := Adapter{ process: process, options: StartOptions{ path: '/fake/program', mode: .attach, pid: 77 }, updates: chan Update{cap: 32}, cancel: chan bool{} }
	defer { dap.close() }
	dap.configure() or { panic(err) }
	settle_stop(mut dap) or { panic(err) }
	dap.capture_snapshot() or { panic(err) }
	if _ := dap.run_command(&Command{ action: .read, address: 0x5000, count: 4 }) {
		panic('A read that crossed a continue event was accepted')
	}
	assert dap.phase == .running
	if _ := dap.execute_control(.pause) { panic('The mock pause should report its late failure') }
	assert dap.phase == .stopped
	dap.capture_snapshot() or { panic(err) }
	groups_before := dap.last_snapshot.groups.len
	if _ := dap.run_command(&Command{ action: .variables, reference: 999 }) {
		panic('Child values from another stop were accepted')
	}
	assert dap.phase == .stopped && dap.last_snapshot.groups.len == groups_before
	if _ := dap.run_to(0x5020) { panic('The mock continue should report its late failure') }
	assert dap.phase == .running
	assert dap.temporary_stop or { panic('A running run-to lost its temporary breakpoint') } == 0x5020
	if _ := dap.execute_control(.pause) { panic('The mock pause should report its late failure') }
	assert dap.phase == .stopped
	dap.remove_temporary_stop() or { panic(err) }
	if _ := dap.execute_control(.step_in) { panic('The mock instruction step should time out') }
	assert dap.phase == .unknown
	if _ := dap.execute_control(.pause) {
		panic('The recovery pause should report its late failure')
	}
	assert dap.phase == .stopped
}

fn test_module_identity_requires_exact_paths_and_invalidates_removed_or_ambiguous_images() {
	mut dap := Adapter{ process: unsafe { nil }, options: StartOptions{ path: '/local/app', mode: .remote, module_path: '/remote/bin/app' }, updates: chan Update{cap: 16} }
	dap.receive_event(&WireMessage{ event: 'module', body: WireBody{ reason: 'removed', module: WireModule{ id: json2.Any('already-removed'), path: '/remote/bin/app', base: '0x5000' } } })
	assert dap.image_module == ''
	dap.receive_event(&WireMessage{ event: 'module', body: WireBody{ module: WireModule{ id: json2.Any('wrong'), path: '/remote/lib/app', name: 'app', base: '0x6000' } } })
	assert dap.image_module == ''
	dap.receive_event(&WireMessage{ event: 'module', body: WireBody{ module: WireModule{ id: json2.Any('main'), path: '/remote/bin/app', base: '0x5000' } } })
	assert dap.image_module == module_identity(json2.Any('main'))
	dap.receive_event(&WireMessage{ event: 'module', body: WireBody{ reason: 'removed', module: WireModule{ id: json2.Any('main') } } })
	assert dap.image_module == ''
	mut update := Update{}
	mut last := Update{}
	for dap.updates.try_pop(mut update) == .success { last = update }
	assert last.mapping_changed && last.image_base == none
	dap.receive_event(&WireMessage{ event: 'module', body: WireBody{ module: WireModule{ id: json2.Any('first'), path: '/remote/bin/app', base: '0x5000' } } })
	dap.receive_event(&WireMessage{ event: 'module', body: WireBody{ module: WireModule{ id: json2.Any('second'), path: '/remote/bin/app', base: '0x9000' } } })
	assert dap.image_ambiguous && dap.image_module == ''
}
