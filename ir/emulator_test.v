// vtest vflags: -ownership
module ir

fn emulation_add_function() Function {
	mut f := new_function('add', 0x1000, .sysv)
	b := f.add_block(0x1000)
	a := f.append(b, Inst{ op: .get_reg, reg: 7, address: 0x1000 })
	x := f.append(b, Inst{ op: .constant, imm: 3, address: 0x1001 })
	r := f.append(b, Inst{ op: .add, a: a, b: x, address: 0x1002 })
	f.set_term(b, Term{ kind: .ret, value: r, address: 0x1003 })
	return f
}

fn test_emulation_matches_strict_interpreter_and_rewinds_return() {
	f := emulation_add_function()
	regions := []EmulationRegion{}
	mut e := new_emulator(&f, &regions)!
	e.set_register(7, 39)!
	e.set_register(4, 0x7000)!
	e.breakpoint(0x1002, true)
	e.run(100)!
	assert e.status().reason == 'breakpoint'
	assert e.address() == 0x1002
	e.run(100)!
	assert e.status().halted
	assert e.status().return_value == '0x2a'
	mut registers := []u64{len: register_count}
	registers[7] = 39
	memory := map[u64]u8{}
	result := evaluate(&f, &registers, &memory, 100)!
	assert e.result == result.return_value
	e.rewind()!
	assert !e.status().halted
	assert e.address() == 0x1003
	e.step()!
	assert e.result == 42
}

fn test_emulation_unknown_inputs_and_calls_are_never_guessed() {
	f := emulation_add_function()
	regions := []EmulationRegion{}
	mut e := new_emulator(&f, &regions)!
	if _ := e.run(100) {
		assert false
	}
	assert e.status().reason.contains('undefined')
	assert !e.status().halted
	mut called := new_function('caller', 0x2000, .sysv)
	b := called.add_block(0x2000)
	called.calls << CallSite{ target: 0x3000, writes: [0], effects_known: true }
	r := called.append(b, Inst{ op: .call, imm: 0, address: 0x2000 })
	called.set_term(b, Term{ kind: .ret, value: r, address: 0x2005 })
	mut c := new_emulator(&called, &regions)!
	if _ := c.step() {
		assert false
	}
	assert c.status().reason.contains('explicit model')
	assert c.status().steps == 0
	c.model(EmulationModel{ target: 0x3000, value: 97 })!
	c.run(10)!
	assert c.result == 97
	assert c.status().modeled_calls == 1
	c.rewind()!
	c.rewind()!
	assert c.status().modeled_calls == 0
	assert !c.known[0]
}

fn test_emulation_permissions_atomic_edits_and_bounded_history() {
	f := emulation_add_function()
	regions := [
		EmulationRegion{ name: 'ram', address: 0x4000, size: 4, writable: true, zero_fill: true },
		EmulationRegion{ name: 'rom', address: 0x4004, size: 4, data: [u8(1), 2, 3, 4] },
	]
	mut e := new_emulator(&f, &regions)!
	bytes := [u8(0xaa), 0xbb]
	if _ := e.write_memory(0x4003, &bytes) {
		assert false
	}
	assert e.read_memory(0x4003, 2)! == [u8(0), 1]
	assert e.status().history == 0
	e.write_memory(0x4001, &bytes)!
	assert e.read_memory(0x4000, 4)! == [u8(0), 0xaa, 0xbb, 0]
	e.rewind()!
	assert e.read_memory(0x4000, 4)! == [u8(0), 0, 0, 0]
	if _ := e.read_memory(~u64(0), 2) {
		assert false
	}
	if _ := e.read_memory(0x5000, 1) {
		assert false
	}
	if _ := e.set_register(58, 1) {
		assert false, '80-bit x87 state cannot be initialized from a scalar'
	}
	if _ := e.set_register(69, 1) {
		assert false, 'opaque AVX-512 state cannot be initialized from a scalar'
	}
	for i in 0 .. 300 { e.set_register(7, u64(i))! }
	assert e.status().history == 256
	assert e.status().history_bytes <= 8 * 1024 * 1024
}

fn test_emulation_memcpy_model_checks_permissions_before_effects() {
	mut f := new_function('copy', 0x1000, .sysv)
	b := f.add_block(0x1000)
	f.calls << CallSite{ target: 0x9000 }
	r := f.append(b, Inst{ op: .call, imm: 0 })
	f.set_term(b, Term{ kind: .ret, value: r })
	regions := [
		EmulationRegion{ address: 0x4000, size: 8, data: [u8(1), 2, 3, 4, 5, 6, 7, 8] },
		EmulationRegion{ address: 0x5000, size: 4, writable: true, zero_fill: true },
	]
	mut e := new_emulator(&f, &regions)!
	e.set_register(7, 0x5000)!
	e.set_register(6, 0x4000)!
	e.set_register(2, 8)!
	e.model(EmulationModel{ target: 0x9000, kind: .memcpy })!
	if _ := e.step() {
		assert false
	}
	assert e.read_memory(0x5000, 4)! == [u8(0), 0, 0, 0]
	assert e.known[7]
	assert e.modeled_calls == 0
	e.set_register(2, 4)!
	e.step()!
	assert e.read_memory(0x5000, 4)! == [u8(1), 2, 3, 4]
	assert !e.known[7]
	e.rewind()!
	assert e.read_memory(0x5000, 4)! == [u8(0), 0, 0, 0]
	assert e.known[7]
}

fn test_emulation_loader_unknown_bytes_require_explicit_initialization() {
	f := emulation_add_function()
	regions := [EmulationRegion{ address: 0x4000, size: 8, data: [u8(9), 0, 0, 0, 0, 0, 0, 0], undefined: [EmulationRange{ address: 0x4000, size: 8 }] }]
	mut e := new_emulator(&f, &regions)!
	if _ := e.read_memory(0x4000, 1) {
		assert false
	}
	bytes := [u8(1), 2, 3, 4, 5, 6, 7, 8]
	e.initialize_memory(0x4000, &bytes)!
	assert e.read_memory(0x4000, 8)! == bytes
	if _ := e.write_memory(0x4000, &bytes) {
		assert false
	}
	e.rewind()!
	if _ := e.read_memory(0x4000, 1) {
		assert false
	}
}

fn test_emulation_import_models_use_distinct_slots_and_abi_argument_roots() {
	mut f := new_function('imports', 0x1000, .sysv)
	b := f.add_block(0x1000)
	count := f.append(b, Inst{ op: .constant, imm: 4 })
	source := f.append(b, Inst{ op: .constant, imm: 0x4000 })
	destination := f.append(b, Inst{ op: .constant, imm: 0x5000 })
	f.calls << CallSite{
		slot:     0x9000
		args:     [count, source, destination]
		arg_regs: [
			2,
			6,
			7,
		]
	}
	r := f.append(b, Inst{ op: .call, imm: 0 })
	f.set_term(b, Term{ kind: .ret, value: r })
	regions := [EmulationRegion{ address: 0x4000, size: 4, data: [u8(1), 2, 3, 4] },
		EmulationRegion{ address: 0x5000, size: 4, writable: true, zero_fill: true }]
	mut e := new_emulator(&f, &regions)!
	e.model(EmulationModel{ target: 0x9001, kind: .memset })!
	if _ := e.run(100) {
		assert false
	}
	assert e.modeled_calls == 0
	assert e.read_memory(0x5000, 4)! == [u8(0), 0, 0, 0]
	e.model(EmulationModel{ target: 0x9000, kind: .memcpy })!
	e.run(100)!
	assert e.result == 0x5000
	assert e.read_memory(0x5000, 4)! == [u8(1), 2, 3, 4]
}

fn test_emulation_breakpoint_continues_past_all_micro_ops_at_one_address() {
	mut f := emulation_add_function()
	f.insts[1].address = 0x1000
	f.insts[2].address = 0x1000
	regions := []EmulationRegion{}
	mut e := new_emulator(&f, &regions)!
	e.set_register(7, 9)!
	e.breakpoint(0x1000, true)
	e.run(100)!
	assert e.halted && e.result == 12
}
