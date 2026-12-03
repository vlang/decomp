// Copyright (c) 2026 Dimitri Fourny and contributors. SPDX-License-Identifier: MIT
// fd-emit/src/interp.rs: an interpreter of the lowered statements, independent
// of the IR interpreter's block/terminator dispatch.
module ir

struct AstMachine {
mut:
	registers         []u64
	entry             []u64
	reg_poison        []bool
	values            []u64
	defined           []bool
	poison            []bool
	locals            []u64
	local_defined     []bool
	local_poison      []bool
	memory            map[u64]u8
	stores            []StoreEvent
	intrinsic_results [][]u64
	initial_memory    map[u64]u8
	options           EvalOptions
	trace             EvalTrace
}

pub fn evaluate_ast(ast &AstProgram, registers &[]u64, memory &map[u64]u8, max_steps int) !EvalResult {
	immutable := ConstMemory(EmptyConstMemory{})
	return evaluate_ast_with_memory(ast, registers, memory, max_steps, &immutable)
}

pub fn evaluate_ast_with_memory(ast &AstProgram, registers &[]u64, memory &map[u64]u8, max_steps int, immutable &ConstMemory) !EvalResult {
	check_ast(ast)!
	mut machine := new_ast_machine(ast, registers, memory, EvalOptions{}, false)
	return run_ast(ast, max_steps, immutable, mut machine)
}

fn new_ast_machine(ast &AstProgram, registers &[]u64, memory &map[u64]u8, options EvalOptions, tracing bool) AstMachine {
	mut machine := AstMachine{
		registers:         registers.clone()
		entry:             registers.clone()
		reg_poison:        []bool{len: register_count}
		values:            []u64{len: ast.function.insts.len}
		defined:           []bool{len: ast.function.insts.len}
		poison:            []bool{len: ast.function.insts.len}
		locals:            []u64{len: ast.function.local_bits.len}
		local_defined:     []bool{len: ast.function.local_bits.len}
		local_poison:      []bool{len: ast.function.local_bits.len}
		memory:            memory.clone()
		initial_memory:    memory.clone()
		intrinsic_results: [][]u64{len: ast.function.insts.len}
		options:           options
		trace:             EvalTrace{ enabled: tracing }
	}
	if machine.registers.len < register_count {
		machine.registers << []u64{len: register_count - machine.registers.len}
		machine.entry << []u64{len: register_count - machine.entry.len}
	}
	return machine
}

// Uses the statement tape's own program counter and storage, with the same
// deterministic external-world oracle as IR checks. No CFG terminator drives it.
pub fn evaluate_ast_trace(ast &AstProgram, registers &[]u64, memory &map[u64]u8, max_steps int, options EvalOptions, immutable &ConstMemory) !EvalTrace {
	check_ast(ast)!
	mut machine := new_ast_machine(ast, registers, memory, options, true)
	run_ast(ast, max_steps, immutable, mut machine) or {
		message := err.msg()
		machine.trace.failure = message.clone()
		machine.trace.events << error_event(&message)
	}
	return machine.trace.clone()
}

fn run_ast(ast &AstProgram, max_steps int, immutable &ConstMemory, mut machine AstMachine) !EvalResult {
	mut pc := 0
	mut steps := 0
	for pc >= 0 && pc < ast.statements.len {
		if steps >= max_steps { return error('interpreter step limit exceeded') }
		steps++
		machine.trace.steps = steps
		statement := ast.statements[pc]
		match statement.kind {
			.evaluate {
				evaluate_statement(&ast.function, statement.value, immutable, mut machine)!
			}
			.jump {
				pc = statement.target
				continue
			}
			.branch {
				if !machine.defined[statement.value] {
					return error('branch condition is undefined')
				}
				if machine.poison[statement.value] {
					return error('branch consumes an undefined value')
				}
				pc = if machine.values[statement.value] & 1 != 0 {
					statement.target
				} else {
					statement.other
				}
				continue
			}
			.return_value {
				id := statement.value
				if id >= 0 && !machine.defined[id] { return error('return value is undefined') }
				if (id >= 0 && machine.poison[id]) || (id < 0 && machine.reg_poison[result_register(ast.function.abi)]) {
					return error('return consumes an undefined value')
				}
				value := if id >= 0 {
					machine.values[id]
				} else {
					machine.registers[result_register(ast.function.abi)]
				}
				if machine.trace.enabled {
					machine.trace.events << end_event(&ast.function, statement.block, .return_event, 0, value, &machine.registers, &machine.values, &machine.defined, &machine.poison, &machine.reg_poison)!
				}
				return EvalResult{value, machine.registers.clone(), machine.reg_poison.clone(), machine.memory.clone(), steps, machine.stores.clone()}
			}
			.terminal {
				if statement.block < 0 { return error('statement program fell through its end') }
				term := ast.function.blocks[statement.block].term
				if machine.options.model_effects && term.kind in [.tail_call, .indirect_jump] {
					if term.value >= 0 && (!machine.defined[term.value] || machine.poison[term.value]) {
						return error('exit target is undefined')
					}
					target := if term.value >= 0 {
						machine.values[term.value]
					} else {
						term.target_address
					}
					kind := if term.kind == .tail_call {
						EvalEventKind.tail_call
					} else {
						EvalEventKind.indirect_jump
					}
					if machine.trace.enabled {
						machine.trace.events << end_event(&ast.function, statement.block, kind, target, 0, &machine.registers, &machine.values, &machine.defined, &machine.poison, &machine.reg_poison)!
					}
					return EvalResult{0, machine.registers.clone(), machine.reg_poison.clone(), machine.memory.clone(), steps, machine.stores.clone()}
				}
				return error('cannot execute ${ast.function.blocks[statement.block].term.kind} terminator')
			}
		}
		pc++
	}
	return error('statement program fell through its end')
}

fn evaluate_statement(f &Function, id int, immutable &ConstMemory, mut state AstMachine) ! {
	inst := f.insts[id]
	for i in 0 .. inst.op.arity() {
		operand := inst.operand(i)
		if !state.defined[operand] { return error('value ${operand} is undefined on this path') }
	}
	a := if inst.a >= 0 { state.values[inst.a] } else { u64(0) }
	b := if inst.b >= 0 { state.values[inst.b] } else { u64(0) }
	c := if inst.c >= 0 { state.values[inst.c] } else { u64(0) }
	pa := inst.a >= 0 && state.poison[inst.a]
	pb := inst.b >= 0 && state.poison[inst.b]
	pc := inst.c >= 0 && state.poison[inst.c]
	state.poison[id] = false
	match inst.op {
		.nop { return }
		.constant { state.values[id] = inst.imm & width_mask(inst.bits) }
		.entry_reg { state.values[id] = state.entry[inst.reg] & width_mask(inst.bits) }
		.get_reg {
			state.values[id] = state.registers[inst.reg] & width_mask(inst.bits)
			state.poison[id] = state.reg_poison[inst.reg]
		}
		.set_reg {
			state.registers[inst.reg] = a & width_mask(inst.bits)
			state.reg_poison[inst.reg] = pa
		}
		.copy_in {
			local := int(inst.imm)
			if !state.local_defined[local] { return error('undefined phi copy local') }
			state.values[id] = state.locals[local] & width_mask(inst.bits)
			state.poison[id] = state.local_poison[local]
		}
		.copy_out {
			local := int(inst.imm)
			state.locals[local] = a & width_mask(inst.bits)
			state.local_defined[local] = true
			state.local_poison[local] = pa
		}
		.load {
			if pa { return error('undefined value used as a load address') }
			mut value := u64(0)
			mut image_value := u64(0)
			mut has_image_value := false
			if loaded := immutable.read_constant(a, inst.bits) {
				image_value = loaded
				has_image_value = true
			}
			for i in 0 .. (inst.bits + 7) / 8 {
				byte := state.memory[a + u64(i)] or {
					if has_image_value {
						u8(image_value >> (i * 8))
					} else {
						if loaded := immutable.read_constant(a + u64(i), 8) {
							u8(loaded)
						} else if state.options.unknown_memory {
							u8(oracle_mix(state.options.seed ^ (a + u64(i))))
						} else {
							return error('unmapped read at 0x${(a + u64(i)):x}')
						}
					}
				}
				value |= u64(byte) << (i * 8)
			}
			state.values[id] = value & width_mask(inst.bits)
		}
		.store {
			if pa || pb { return error('undefined value used by a store') }
			for i in 0 .. (inst.bits + 7) / 8 { state.memory[a + u64(i)] = u8(b >> (i * 8)) }
			state.stores << StoreEvent{a, b & width_mask(inst.bits), inst.bits}
			if state.trace.enabled {
				state.trace.events << EvalEvent{ kind: .store, address: inst.address, target: a, value: b & width_mask(inst.bits), bits: inst.bits }
			}
		}
		.trap_if {
			if pa { return error('undefined trap condition') }
			if a != 0 { return error('explicit trap at 0x${inst.address:x}') }
		}
		.undef {
			if state.options.sample_undef {
				key := if inst.undef_kind == .clobber {
					u64(inst.reg + 1) ^ u64(0x40e37ad85d137ad9)
				} else {
					inst.address ^ u64(inst.undef_kind)
				}
				state.values[id] = oracle_mix(state.options.seed ^ key) & width_mask(inst.bits)
			} else {
				state.poison[id] = true
			}
		}
		.unknown {
			if !state.options.model_effects {
				return error('unknown effect: ${f.effects[int(inst.imm)].name}')
			}
			site := &f.effects[int(inst.imm)]
			event := unknown_event(f, site, &state.registers, &state.values, &state.defined, &state.poison, &state.reg_poison, inst.address)!
			oracle_effect(&event, &site.writes, &[]int{}, site.writes_memory, state.options, immutable, &state.initial_memory, mut state.trace, mut state.registers, mut state.reg_poison, mut state.memory)
		}
		.call {
			if !state.options.model_effects { return error('external calls need a call model') }
			site := &f.calls[int(inst.imm)]
			event := call_event(f, site, &state.values, &state.defined, &state.poison, inst.address)!
			writes := site.written_registers(f.abi)
			oracle_effect(&event, &writes, &site.clobbers, site.writes_memory, state.options, immutable, &state.initial_memory, mut state.trace, mut state.registers, mut state.reg_poison, mut state.memory)
			state.values[id] = state.registers[site.effective_result_register(f.abi)] & width_mask(inst.bits)
			if site.no_return { return error('call does not return') }
		}
		.intrinsic {
			site := &f.intrinsics[int(inst.imm)]
			mut args := []u64{}
			for arg in site.args {
				if !state.defined[arg] || state.poison[arg] {
					return error('intrinsic operand is undefined')
				}
				args << state.values[arg]
			}
			state.intrinsic_results[id] = intrinsic_values_with_memory(site, &args, inst.address, state.options, immutable, mut state.memory, mut state.stores, mut state.trace)!
		}
		.intrinsic_result {
			if int(inst.imm) >= state.intrinsic_results[inst.a].len {
				return error('intrinsic result is undefined')
			}
			state.values[id] = state.intrinsic_results[inst.a][int(inst.imm)] & width_mask(inst.bits)
		}
		.phi { return error('unlowered phi in statement tree') }
		else {
			state.poison[id] = if inst.op == .select {
				pa || (if a & 1 != 0 { pb } else { pc })
			} else {
				pa || pb || pc
			}
			if state.poison[id] && inst.op.may_trap() {
				return error('undefined operand may cause an arithmetic trap')
			}
			if !state.poison[id] {
				a_bits := if inst.a >= 0 { f.insts[inst.a].bits } else { inst.bits }
				b_bits := if inst.b >= 0 { f.insts[inst.b].bits } else { inst.bits }
				state.values[id] = eval_scalar(inst.op, inst.bits, a, b, c, a_bits, b_bits, inst.imm)!
			}
		}
	}
	state.defined[id] = inst.op.has_value()
}
