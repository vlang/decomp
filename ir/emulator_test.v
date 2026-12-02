module ir

fn emulation_arithmetic() Function {
	mut f := new_function('add', 0x1000, .sysv)
	b := f.add_block(0x1000)
	x := f.append(b, Inst{ op: .get_reg, reg: 7, address: 0x1000 })
	c := f.append(b, Inst{ op: .constant, imm: 7, address: 0x1000 })
	v := f.append(b, Inst{ op: .add, a: x, b: c, address: 0x1000 })
	f.append(b, Inst{ op: .set_reg, reg: 0, a: v, address: 0x1000 })
	f.set_term(b, Term{ kind: .ret, address: 0x1004 })
	return f
}

fn test_emulator_steps_edits_restores_and_matches_reference_evaluation() {
	f := emulation_arithmetic()
	for input in [u64(0), 1, 42, ~u64(0)] {
		mut emu := new_emulator(&f, &{
			7: input
		}, &[]EmulationRegion{}) or { panic(err) }
		emu.step_instruction() or { panic(err) }
		assert emu.address() == 0x1004
		assert emu.state.registers[0] == input + 7
		assert !emu.state.finished
		emu.step() or { panic(err) }
		assert emu.state.finished
		assert emu.state.result or { panic('missing return') } == input + 7
		mut registers := []u64{len: register_count}
		registers[7] = input
		oracle := evaluate(&f, &registers, &map[u64]u8{}, 100) or { panic(err) }
		assert emu.state.result or { panic('missing return') } == oracle.return_value
		emu.restore(1) or { panic(err) }
		emu.set_register(7, 100) or { panic(err) }
		emu.run(100) or { panic(err) }
		assert emu.state.result or { panic('missing return') } == 107
	}
}

fn test_emulator_never_invents_missing_inputs_and_breakpoints_do_not_execute() {
	f := emulation_arithmetic()
	mut emu := new_emulator(&f, &map[int]u64{}, &[]EmulationRegion{}) or { panic(err) }
	emu.breakpoints[0x1000] = true
	emu.run(100) or { panic(err) }
	assert emu.state.steps == 0
	assert emu.state.reason == 'breakpoint'
	emu.breakpoints.clear()
	mut rejected := false
	emu.run(100) or { rejected = true }
	assert rejected
	assert !emu.state.finished
	assert emu.state.reason.contains('unspecified')
	emu.restore(1) or { panic(err) }
	emu.set_register(7, 5) or { panic(err) }
	emu.run(100) or { panic(err) }
	assert emu.state.result or { panic('missing return') } == 12
}

fn test_emulator_memory_store_is_atomic_and_analyst_edits_are_reversible() {
	f := emulation_arithmetic()
	regions := [
		EmulationRegion{ address: 0x2000, size: 4, data: [u8(1), 2], writable: true },
		EmulationRegion{ address: 0x2004, size: 4, data: [u8(9)], writable: false },
	]
	mut emu := new_emulator(&f, &{
		7: u64(0)
	}, &regions) or { panic(err) }
	assert emu.read_memory(0x2000, 8) or { panic(err) } == [u8(1), 2, 0, 0, 9, 0, 0, 0]
	mut rejected := false
	emu.write_bytes(0x2002, &[u8(8), 8, 8], false) or { rejected = true }
	assert rejected
	assert emu.state.memory.len == 0
	emu.write_memory(0x2004, &[u8(5)]) or { panic(err) }
	assert emu.read_memory(0x2004, 1) or { panic(err) } == [u8(5)]
	emu.restore(1) or { panic(err) }
	assert emu.read_memory(0x2004, 1) or { panic(err) } == [u8(9)]
	rejected = false
	emu.write_memory(0x2007, &[u8(7), 8]) or { rejected = true }
	assert rejected
	assert emu.state.memory.len == 0
	if _ := emu.read_memory(~u64(0), 2) {
		assert false
	}
}

fn test_emulator_models_only_explicit_calls_and_invalidates_volatile_registers() {
	mut f := new_function('caller', 0x3000, .sysv)
	b := f.add_block(0x3000)
	arg := f.append(b, Inst{ op: .get_reg, reg: 7, address: 0x3000 })
	site := f.add_call(CallSite{ target: 0x9000, name: 'external', args: [arg], arg_regs: [7] })
	call := f.append(b, Inst{ op: .call, imm: u64(site), address: 0x3000 })
	f.set_term(b, Term{ kind: .ret, value: call, address: 0x3005 })
	mut emu := new_emulator(&f, &{
		7: u64(123)
		1: u64(12)
	}, &[]EmulationRegion{}) or { panic(err) }
	mut rejected := false
	emu.run(100) or { rejected = true }
	assert rejected
	assert emu.state.position == 1
	assert emu.state.register_known[1]
	emu.add_model(EmulationCallModel{ target: 0x9000, kind: .identity }) or { panic(err) }
	emu.run(100) or { panic(err) }
	assert emu.state.result or { panic('missing result') } == 123
	assert !emu.state.register_known[1]
}

fn test_emulator_unknown_effect_is_a_recoverable_stop() {
	mut f := new_function('opaque', 0x1000, .sysv)
	b := f.add_block(0x1000)
	site := f.add_effect(EffectSite{ name: 'unimplemented', writes_memory: true })
	f.append(b, Inst{ op: .unknown, imm: u64(site), bits: 0, address: 0x1000 })
	f.set_term(b, Term{ kind: .ret, address: 0x1001 })
	mut emu := new_emulator(&f, &{
		0: u64(42)
	}, &[]EmulationRegion{}) or { panic(err) }
	mut rejected := false
	emu.run(100) or { rejected = true }
	assert rejected
	assert emu.state.steps == 0
	assert emu.state.position == 0
	assert emu.state.reason.contains('unsupported instruction effect')
	assert emu.state.registers[0] == 42
}

fn test_emulator_return_at_budget_boundary_is_not_a_limit_and_models_resolve_storage() {
	mut f := new_function('call', 0x1000, .sysv)
	b := f.add_block(0x1000)
	first := f.append(b, Inst{ op: .constant, imm: 99 })
	second := f.append(b, Inst{ op: .constant, imm: 42 })
	// A target/flow assertion does not imply an asserted parameter signature.
	site := f.add_call(CallSite{ target: 0x2000, args: [first, second], arg_regs: [6, 7], asserted: true })
	value := f.append(b, Inst{ op: .call, imm: u64(site) })
	f.set_term(b, Term{ kind: .ret, value: value })
	mut emu := new_emulator(&f, &map[int]u64{}, &[]EmulationRegion{}) or { panic(err) }
	emu.add_model(EmulationCallModel{ target: 0x2000, kind: .identity }) or { panic(err) }
	emu.run(4) or { panic(err) }
	assert emu.state.finished
	assert emu.state.reason == 'returned'
	assert emu.state.result or { panic('missing return') } == 42
}

fn test_emulator_asserted_parameter_order_preserves_stack_positions() {
	mut f := new_function('custom_parameters', 0x1000, .sysv)
	b := f.add_block(0x1000)
	low := f.append(b, Inst{ op: .constant, imm: 30 })
	high := f.append(b, Inst{ op: .constant, imm: 100 })
	site := f.add_call(CallSite{
		target:             0x2000
		args:               [low, high]
		arg_regs:           [3, 10]
		parameter_regs:     [10, -1, 3]
		signature_asserted: true
		stack_params:       [StackParameter{ offset: 8, bits: 64 }]
		asserted:           true
		effects_known:      true
		writes:             [11]
		result_reg:         11
	})
	value := f.append(b, Inst{ op: .call, imm: u64(site) })
	f.set_term(b, Term{ kind: .ret, value: value })
	for argument, expected in [u64(100), 0, 30] {
		mut emu := new_emulator(&f, &map[int]u64{}, &[]EmulationRegion{}) or { panic(err) }
		emu.add_model(EmulationCallModel{ target: 0x2000, kind: .identity, argument: argument }) or { panic(err) }
		if argument == 1 {
			mut rejected := false
			emu.run(100) or {
				assert err.msg().contains('stack argument')
				rejected = true
			}
			assert rejected && emu.state.position == 2
			assert !emu.state.register_known[11]
		} else {
			emu.run(100) or { panic(err) }
			assert emu.state.result or { panic('missing return') } == expected
		}
	}
	mut malformed := f.clone()
	malformed.calls[site].parameter_regs = [9, -1, 3]
	mut rejected := false
	new_emulator(&malformed, &map[int]u64{}, &[]EmulationRegion{}) or { rejected = true }
	assert rejected
}

fn test_emulator_call_projection_preserves_known_and_unknown_unchanged_registers() {
	mut f := new_function('preserve_all', 0x1000, .sysv)
	b := f.add_block(0x1000)
	site := f.add_call(CallSite{ target: 0x2000, effects_known: true })
	value := f.append(b, Inst{ op: .call, imm: u64(site) })
	// An inferred preserve-all contract retains the lifter's ordinary projection.
	f.append(b, Inst{ op: .set_reg, reg: 0, a: value })
	f.set_term(b, Term{ kind: .ret })
	mut emu := new_emulator(&f, &{
		0: u64(7)
	}, &[]EmulationRegion{}) or { panic(err) }
	emu.add_model(EmulationCallModel{ target: 0x2000, kind: .constant, value: 42 }) or { panic(err) }
	emu.run(100) or { panic(err) }
	assert emu.state.result or { panic('missing return') } == 7
	assert emu.state.registers[0] == 7
	mut unknown := new_emulator(&f, &map[int]u64{}, &[]EmulationRegion{}) or { panic(err) }
	unknown.add_model(EmulationCallModel{ target: 0x2000, kind: .constant, value: 42 }) or { panic(err) }
	mut rejected := false
	unknown.run(100) or { rejected = true }
	assert rejected && unknown.state.poison[value]
	assert !unknown.state.register_known[0] && !unknown.state.finished
}

fn test_emulator_void_calls_preserve_or_clobber_without_inventing_results() {
	for clobber in [false, true] {
		mut f := new_function('void_call', 0x1000, .sysv)
		b := f.add_block(0x1000)
		site := f.add_call(CallSite{
			target:             0x2000
			asserted:           true
			signature_asserted: true
			effects_known:      true
			clobbers:           if clobber { [0] } else { []int{} }
		})
		f.set_term(b, Term{ kind: .tail_call, site: site, target_address: 0x2000 })
		mut emu := new_emulator(&f, &{
			0: u64(7)
		}, &[]EmulationRegion{}) or { panic(err) }
		emu.add_model(EmulationCallModel{ target: 0x2000, kind: .constant, value: 42 }) or { panic(err) }
		emu.run(1) or { panic(err) }
		assert emu.state.finished
		assert emu.state.result == none
		assert emu.state.registers[0] == 7
		assert emu.state.register_known[0] == !clobber
	}
}

fn test_emulator_unknown_preserved_tail_result_stops_before_model_memory_effects() {
	mut f := new_function('tail_fill', 0x1000, .sysv)
	b := f.add_block(0x1000)
	destination := f.append(b, Inst{ op: .constant, imm: 0x3000 })
	value := f.append(b, Inst{ op: .constant, imm: 42 })
	length := f.append(b, Inst{ op: .constant, imm: 1 })
	site := f.add_call(CallSite{
		target:        0x2000
		args:          [destination, value, length]
		arg_regs:      [7, 6, 2]
		effects_known: true
		clobbers:      [1]
	})
	f.set_term(b, Term{ kind: .tail_call, site: site, target_address: 0x2000 })
	regions := [EmulationRegion{ address: 0x3000, size: 1, data: [u8(9)], writable: true }]
	mut emu := new_emulator(&f, &{
		1: u64(7)
	}, &regions) or { panic(err) }
	emu.add_model(EmulationCallModel{ target: 0x2000, kind: .memset }) or { panic(err) }
	mut rejected := false
	emu.run(100) or {
		assert err.msg().contains('return register is unspecified')
		rejected = true
	}
	assert rejected && !emu.state.finished
	assert emu.state.memory.len == 0
	assert emu.state.register_known[1] && emu.state.registers[1] == 7
	assert emu.read_memory(0x3000, 1) or { panic(err) } == [u8(9)]
}

fn test_emulator_loops_obey_budget_and_retained_history_is_bounded() {
	mut f := new_function('loop', 0x1000, .sysv)
	b := f.add_block(0x1000)
	f.set_term(b, Term{ kind: .jump, target: b, address: 0x1000 })
	mut emu := new_emulator(&f, &map[int]u64{}, &[]EmulationRegion{}) or { panic(err) }
	emu.run(10) or { panic(err) }
	assert emu.state.steps == 10
	assert emu.state.reason == 'step limit'
	for _ in 0 .. 150 { emu.step_instruction() or { panic(err) } }
	assert emu.history.len <= 128
	mut rejected := false
	emu.restore(1) or { rejected = true }
	assert rejected
}
