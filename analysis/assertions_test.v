// vtest vflags: -ownership
module analysis

import ir

struct AssertionMemory {}

fn (m AssertionMemory) read_constant(address u64, bits int) ?u64 { return none }

fn asserted_registers(values []int) RegisterSet {
	mut out := RegisterSet{}
	for reg in values { out.insert(reg) }
	return out
}

fn asserted_prototype(abi ir.Abi, argument int, result int, bits int) Prototype {
	return Prototype{
		abi:        abi
		has_abi:    true
		asserted:   true
		provenance: 'fixture analyst: checked custom interface'
		params:     [ProtoParam{ loc: Location{ reg: argument }, bits: bits, name: 'input' }]
		reads:      asserted_registers([argument])
		writes:     asserted_registers([result])
		result:     ResultShape{ kind: .value, reg: result, bits: 64, evidence: .asserted }
		lifted:     true
		evidence:   .asserted
	}
}

fn test_asserted_storage_validation_rejects_overlaps_architectures_and_sp_writes() {
	p := asserted_prototype(.sysv, 10, 11, 16)
	validate_asserted_prototype(&p, .sysv)!
	assert ir.storage_register('xmm3', .sysv)! == 82
	assert ir.storage_register('v3', .aapcs64)! == 176
	assert ir.effect_register('cf', .sysv)! == 16
	assert ir.effect_register('st0', .sysv)! == 58
	assert ir.named_abi('windows_arm64', .aapcs64)! == .windows_arm64
	mut rejected := false
	validate_asserted_prototype(&p, .aapcs64) or { rejected = true }
	assert rejected
	duplicate := Prototype{
		asserted: true
		lifted:   true
		reads:    p.reads
		writes:   p.writes
		result:   p.result
		params:   [
			p.params[0].clone(),
			p.params[0].clone(),
		]
	}
	rejected = false
	validate_asserted_prototype(&duplicate, .sysv) or { rejected = true }
	assert rejected
	stack := Prototype{
		asserted: true
		lifted:   true
		reads:    asserted_registers([4])
		result:   ResultShape{ kind: .void_ }
		params:   [
			ProtoParam{ loc: Location{ kind: .stack, offset: 24 }, bits: 32 },
			ProtoParam{ loc: Location{ kind: .stack, offset: 26 }, bits: 16 },
		]
	}
	rejected = false
	validate_asserted_prototype(&stack, .sysv) or { rejected = true }
	assert rejected
	sp := Prototype{ asserted: true, lifted: true, result: ResultShape{ kind: .void_ }, clobbers: asserted_registers([4]) }
	rejected = false
	validate_asserted_prototype(&sp, .sysv) or { rejected = true }
	assert rejected
}

fn test_default_caller_saved_effects_allow_opaque_state_but_not_wide_value_storage() {
	for abi in [ir.Abi.sysv, .win64, .aapcs64, .darwin_arm64, .windows_arm64] {
		all := asserted_registers(ir.caller_saved_registers(abi))
		proto := Prototype{ abi: abi, has_abi: true, asserted: true, lifted: true, result: ResultShape{ kind: .void_ }, clobbers: all }
		validate_asserted_prototype(&proto, abi)!
	}
	wide := Prototype{ asserted: true, lifted: true, result: ResultShape{ kind: .void_ }, reads: asserted_registers([58]) }
	mut rejected := false
	validate_asserted_prototype(&wide, .sysv) or { rejected = true }
	assert rejected
}

fn test_asserted_call_storage_changes_machine_effects_and_preserves_default_result() {
	for abi in [ir.Abi.sysv, .aapcs64] {
		arg := if abi.is_arm64() { 153 } else { 3 }
		result_reg := if abi.is_arm64() { 145 } else { 10 }
		mut f := ir.new_function('custom_call', 0x1000, abi)
		f.add_block(0x1000)
		site := f.add_call(ir.CallSite{ target: 0x2000, writes: ir.caller_saved_registers(abi) })
		call := f.append(0, ir.Inst{ op: .call, imm: u64(site), address: 0x1004 })
		f.append(0, ir.Inst{ op: .set_reg, a: call, reg: ir.result_register(abi) })
		output := f.append(0, ir.Inst{ op: .get_reg, reg: result_reg })
		f.set_term(0, ir.Term{ kind: .ret, value: output })
		proto := asserted_prototype(abi, arg, result_reg, 8)
		ctx := InterfaceContext{
			prototypes: {
				u64(0x2000): proto
			}
		}
		apply_asserted_calls(mut f, &ctx)!
		assert f.calls[0].arg_regs == [arg]
		assert f.calls[0].parameter_regs == [arg] && f.calls[0].signature_asserted
		assert f.insts[f.calls[0].args[0]].bits == 8
		assert f.calls[0].writes == [result_reg]
		assert f.calls[0].asserted
		assert f.calls[0].result_reg == result_reg
		mut registers := []u64{len: ir.register_count}
		registers[ir.result_register(abi)] = 0x1234
		registers[arg] = 0xaabbccddeeff1234
		memory := map[u64]u8{}
		options := ir.EvalOptions{ model_effects: true, seed: 42 }
		before := ir.evaluate_with(&f, &registers, &memory, 1000, options)!
		assert before.registers[ir.result_register(abi)] == 0x1234
		assert before.return_value == before.registers[result_reg]
		assert before.return_value != 0
		ir.optimize(mut f)!
		after := ir.evaluate_with(&f, &registers, &memory, 1000, options)!
		assert before.return_value == after.return_value
		assert after.registers[ir.result_register(abi)] == 0x1234
		ast := ir.lower_ast(&f)!
		immutable := ir.ConstMemory(AssertionMemory{})
		_ = ir.check_ast_equivalent(&f, &ast, &ir.EquivOptions{ runs: 8 }, &immutable)!
	}
}

fn test_mixed_abi_summary_uses_callee_parameter_slots_and_widths() {
	mut f := ir.new_function('win64_to_sysv', 0x1000, .win64)
	f.add_block(0x1000)
	input := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
	site := f.add_call(ir.CallSite{ target: 0x2000, args: [input], arg_regs: [7], writes: [0], effects_known: true, abi: .sysv, has_abi: true })
	call := f.append(0, ir.Inst{ op: .call, imm: u64(site), address: 0x1004 })
	f.append(0, ir.Inst{ op: .set_reg, a: call, reg: 0 })
	sp := f.append(0, ir.Inst{ op: .get_reg, reg: 4 })
	eight := f.append(0, ir.Inst{ op: .constant, imm: 8 })
	end := f.append(0, ir.Inst{ op: .add, a: sp, b: eight })
	f.append(0, ir.Inst{ op: .set_reg, a: end, reg: 4 })
	f.set_term(0, ir.Term{ kind: .ret, value: call })
	contract := FunctionContract{ known: true, abi: .sysv, has_abi: true, reads: asserted_registers([7]), writes: asserted_registers([0]), read_widths: 3, params: ParamShape{ present: 1, int_widths: 3 }, result: ResultShape{ kind: .value, reg: 0, bits: 64 } }
	ctx := InterfaceContext{
		contracts: {
			u64(0x2000): contract
		}
	}
	mut frame := analyze_stack(mut f, &StackContext{})!
	ir.optimize(mut f)!
	refresh_frame(&f, mut frame)!
	facts := analyze_interface(mut f, &frame, &ctx)!
	assert facts.interface.check == '', facts.interface.check
	assert facts.interface.calls.len == 1
	arg := facts.interface.args[facts.interface.calls[0].args_start].clone()
	assert arg.loc.reg == 7
	assert arg.bits == 8
	assert facts.contract.abi == .win64
	assert facts.contract.read_bits(.win64, 7) == 8
}

fn test_unknown_tail_uses_its_calling_convention_not_own_custom_effects() {
	mut f := ir.new_function('tail_other_abi', 0x1000, .win64)
	f.add_block(0x1000)
	site := f.add_call(ir.CallSite{ abi: .sysv, has_abi: true })
	f.set_term(0, ir.Term{ kind: .tail_call, site: site, address: 0x1000 })
	ctx := InterfaceContext{
		own:       asserted_prototype(.win64, 1, 0, 64)
		has_own:   true
		site_abis: {
			u64(0x1000): ir.Abi.sysv
		}
	}
	reads, preserves, returns := tail_sets(&f, &ctx, 0)
	assert reads.contains(7) && reads.contains(6)
	assert !preserves.contains(7) && !preserves.contains(6)
	assert returns
}

fn test_return_assertion_overrides_library_noreturn_for_tail_analysis() {
	mut f := ir.new_function('returning_import_tail', 0x1000, .sysv)
	f.add_block(0x1000)
	site := f.add_call(ir.CallSite{ target: 0x2000, return_asserted: true })
	f.set_term(0, ir.Term{ kind: .tail_call, site: site, target_address: 0x2000, address: 0x1000 })
	proto := Prototype{ lifted: true, noreturn: true, reads: asserted_registers([7]), result: ResultShape{ kind: .void_ } }
	ctx := InterfaceContext{
		prototypes:   {
			u64(0x2000): proto
		}
		site_returns: {
			u64(0x1000): false
		}
	}
	view := callee_view(&ctx, 0x1000, 0x2000)
	assert !view.contract.noreturn
	assert view.evidence == .asserted
	assert !view.asserted // A return assertion does not invent a storage signature.
	reads, _, returns := tail_sets(&f, &ctx, 0)
	assert returns && reads.contains(7)
}

fn test_callsite_signature_precedes_function_signature_and_inferred_contract() {
	mut f := ir.new_function('two_calls', 0x1000, .sysv)
	f.add_block(0x1000)
	for address in [u64(0x1004), 0x1008] {
		site := f.add_call(ir.CallSite{ target: 0x2000 })
		f.append(0, ir.Inst{ op: .call, imm: u64(site), address: address })
	}
	value := f.append(0, ir.Inst{ op: .get_reg, reg: 0 })
	f.set_term(0, ir.Term{ kind: .ret, value: value })
	global := asserted_prototype(.sysv, 7, 0, 64)
	specific := asserted_prototype(.win64, 1, 10, 32)
	ctx := InterfaceContext{
		prototypes:      {
			u64(0x2000): global
		}
		site_prototypes: {
			u64(0x1004): specific
		}
		contracts:       {
			u64(0x2000): bottom_contract(false)
		}
	}
	apply_asserted_calls(mut f, &ctx)!
	assert f.calls[0].arg_regs == [1]
	assert f.calls[0].result_reg == 10
	assert f.calls[1].arg_regs == [7]
	assert f.calls[1].result_reg == 0
	assert callee_view(&ctx, 0x1004, 0x2000).evidence == .asserted
	assert callee_view(&ctx, 0x1008, 0x2000).evidence == .asserted
}

fn test_noreturn_call_assertion_removes_following_effects_and_preserves_provenance() {
	mut f := ir.new_function('stop', 0x1000, .sysv)
	f.add_block(0x1000)
	site := f.add_call(ir.CallSite{ target: 0x2000 })
	f.append(0, ir.Inst{ op: .call, imm: u64(site), address: 0x1004 })
	address := f.append(0, ir.Inst{ op: .constant, imm: 0x3000 })
	value := f.append(0, ir.Inst{ op: .constant, imm: 42 })
	f.append(0, ir.Inst{ op: .store, a: address, b: value })
	f.set_term(0, ir.Term{ kind: .ret, value: value })
	proto := Prototype{ asserted: true, lifted: true, noreturn: true, result: ResultShape{ kind: .void_ }, provenance: 'analyst: terminates process' }
	ctx := InterfaceContext{
		prototypes: {
			u64(0x2000): proto
		}
	}
	apply_asserted_calls(mut f, &ctx)!
	assert f.blocks[0].term.kind == .unreachable
	assert f.calls[0].no_return
	assert f.calls[0].provenance == 'analyst: terminates process'
	for id in f.blocks[0].instructions {
		assert f.insts[id].op != .store
	}
	ir.optimize(mut f)!
	assert f.blocks[0].term.kind == .unreachable
}

fn test_explicit_callsite_returning_behavior_precedes_global_noreturn_signature() {
	mut f := ir.new_function('site_returns', 0x1000, .sysv)
	f.add_block(0x1000)
	site := f.add_call(ir.CallSite{ target: 0x2000, return_asserted: true, no_return: false, asserted: true, provenance: 'analyst: this call returns' })
	f.append(0, ir.Inst{ op: .call, imm: u64(site), address: 0x1004 })
	value := f.append(0, ir.Inst{ op: .constant, imm: 42 })
	f.set_term(0, ir.Term{ kind: .ret, value: value })
	proto := Prototype{ asserted: true, lifted: true, noreturn: true, result: ResultShape{ kind: .void_ }, provenance: 'analyst: general function contract' }
	ctx := InterfaceContext{
		prototypes: {
			u64(0x2000): proto
		}
	}
	apply_asserted_calls(mut f, &ctx)!
	assert !f.calls[0].no_return
	assert f.blocks[0].term.kind == .ret
	assert f.calls[0].provenance.contains('this call returns')
	assert f.calls[0].provenance.contains('general function contract')
}

fn test_asserted_custom_own_parameter_width_is_independently_checked() {
	for body_bits in [8, 64] {
		mut f := ir.new_function('own', 0x1000, .sysv)
		f.add_block(0x1000)
		input := f.append(0, ir.Inst{ op: .get_reg, reg: 10 })
		value := if body_bits == 8 {
			low := f.append(0, ir.Inst{ op: .trunc, a: input, bits: 8 })
			f.append(0, ir.Inst{ op: .zext, a: low })
		} else {
			input
		}
		f.append(0, ir.Inst{ op: .set_reg, a: value, reg: 11 })
		sp := f.append(0, ir.Inst{ op: .get_reg, reg: 4 })
		eight := f.append(0, ir.Inst{ op: .constant, imm: 8 })
		end := f.append(0, ir.Inst{ op: .add, a: sp, b: eight })
		f.append(0, ir.Inst{ op: .set_reg, reg: 4, a: end })
		f.set_term(0, ir.Term{ kind: .ret, value: value })
		proto := asserted_prototype(.sysv, 10, 11, 8)
		ctx := InterfaceContext{ own: proto, has_own: true }
		mut frame := analyze_stack(mut f, &StackContext{})!
		ir.optimize(mut f)!
		refresh_frame(&f, mut frame)!
		facts := analyze_interface(mut f, &frame, &ctx)!
		assert facts.interface.params.len == 1
		assert facts.interface.params[0].loc.reg == 10
		assert facts.interface.params[0].evidence == .asserted
		assert facts.interface.result.shape.reg == 11
		assert facts.interface.result.shape.evidence == .asserted
		assert facts.contract.asserted
		assert facts.contract.read_bits(.sysv, 10) == 8
		assert (facts.interface.check == '') == (body_bits == 8), facts.interface.check
	}
}

fn test_asserted_stack_arguments_resolve_exact_subword_offset() {
	frame := FrameInfo{
		calls:      [CallFrame{ inst: 9, sp_known: true, sp: -48, args_len: 1 }]
		stack_args: [StackArgument{ offset: -32, size: 2, value: 7, store: 8 }]
	}
	param := ProtoParam{ loc: Location{ kind: .stack, offset: 24 }, bits: 16, name: 'word' }
	arg := asserted_stack_argument(&frame, 9, 0, &param, .sysv)
	assert arg.value == 7
	assert arg.loc.offset == 24
	assert arg.bits == 16
}

struct AssertedStackCase {
	own_abi  ir.Abi
	call_abi ir.Abi
	offset   i64
}

fn test_asserted_stack_extents_survive_frame_analysis_and_mixed_abi_shadow_space() {
	for case in [
		AssertedStackCase{.sysv, .sysv, 9},
		AssertedStackCase{.win64, .sysv, 8},
		AssertedStackCase{.win64, .win64, 9},
		AssertedStackCase{.windows_arm64, .aapcs64, 3},
	] {
		sp_reg := ir.stack_register(case.own_abi)
		result_reg := ir.result_register(case.call_abi)
		mut f := ir.new_function('asserted_stack', 0x1000, case.own_abi)
		f.add_block(0x1000)
		entry_sp := f.append(0, ir.Inst{ op: .get_reg, reg: sp_reg })
		sixty_four := f.append(0, ir.Inst{ op: .constant, imm: 64 })
		call_sp := f.append(0, ir.Inst{ op: .sub, a: entry_sp, b: sixty_four })
		f.append(0, ir.Inst{ op: .set_reg, reg: sp_reg, a: call_sp })
		delta := case.offset - ir.return_address_size(case.call_abi)
		displacement := f.append(0, ir.Inst{ op: .constant, imm: u64(delta) })
		address := f.append(0, ir.Inst{ op: .add, a: call_sp, b: displacement })
		value := f.append(0, ir.Inst{ op: .constant, bits: 16, imm: 0x1234 })
		store := f.append(0, ir.Inst{ op: .store, bits: 16, a: address, b: value })
		site := f.add_call(ir.CallSite{ target: 0x2000, abi: case.call_abi, has_abi: true })
		call := f.append(0, ir.Inst{ op: .call, imm: u64(site), address: 0x1010 })
		f.append(0, ir.Inst{ op: .set_reg, reg: result_reg, a: call })
		return_bytes := f.append(0, ir.Inst{ op: .constant, imm: u64(ir.return_address_size(case.own_abi)) })
		end_sp := f.append(0, ir.Inst{ op: .add, a: entry_sp, b: return_bytes })
		f.append(0, ir.Inst{ op: .set_reg, reg: sp_reg, a: end_sp })
		f.set_term(0, ir.Term{ kind: .ret, value: call })
		proto := Prototype{
			abi:        case.call_abi
			has_abi:    true
			asserted:   true
			lifted:     true
			provenance: 'analyst: packed word in explicit call storage'
			params:     [ProtoParam{ loc: Location{ kind: .stack, offset: case.offset }, bits: 16, name: 'word' }]
			reads:      asserted_registers([sp_reg])
			writes:     asserted_registers([result_reg])
			result:     ResultShape{ kind: .value, reg: result_reg, bits: 64, evidence: .asserted }
		}
		ctx := InterfaceContext{
			prototypes: {
				u64(0x2000): proto
			}
		}
		apply_asserted_calls(mut f, &ctx)!
		assert f.calls[site].signature_asserted && f.calls[site].parameter_regs == [-1]
		before := f.clone()
		mut frame := analyze_stack(mut f, &StackContext{})!
		assert f.insts[store].op == .store
		assert frame.stack_args.len == 1
		assert frame.stack_args[0].offset == -64 + delta
		assert frame.stack_args[0].size == 2
		assert frame.slots[frame.slot_at(-64 + delta)].kind == .memory
		checked := check_frame(&before, &f, &frame, &FrameCheckOptions{ runs: 8 })!
		assert checked.runs == 8 && checked.unsupported_runs == 0
		mut wrong := f.clone()
		wrong.insts[store].op = .nop
		mut rejected := false
		check_frame(&before, &wrong, &frame, &FrameCheckOptions{ runs: 4 }) or { rejected = true }
		assert rejected
		ir.optimize(mut f)!
		refresh_frame(&f, mut frame)!
		facts := analyze_interface(mut f, &frame, &ctx)!
		assert facts.interface.check == '', facts.interface.check
		assert facts.interface.calls.len == 1
		arg := facts.interface.args[facts.interface.calls[0].args_start].clone()
		assert arg.loc.kind == .stack && arg.loc.offset == case.offset
		assert arg.bits == 16 && facts.interface.calls[0].asserted
		assert arg.value >= 0
		assert constant(&f, arg.value) or { u64(0) } == 0x1234
		assert f.insts[store].op == .store
		assert ir.emit(&f).contains('__store16(')
	}
}

fn test_callsite_types_follow_custom_result_and_do_not_reuse_target_types() {
	mut f := ir.new_function('site_types', 0x1000, .sysv)
	f.add_block(0x1000)
	site := f.add_call(ir.CallSite{ target: 0x2000 })
	call := f.append(0, ir.Inst{ op: .call, imm: u64(site), address: 0x1004 })
	f.append(0, ir.Inst{ op: .set_reg, a: call, reg: 0 })
	pointer := f.append(0, ir.Inst{ op: .get_reg, reg: 10 })
	loaded := f.append(0, ir.Inst{ op: .load, a: pointer, bits: 32 })
	value := f.append(0, ir.Inst{ op: .zext, a: loaded })
	f.append(0, ir.Inst{ op: .set_reg, a: value, reg: 0 })
	sp := f.append(0, ir.Inst{ op: .get_reg, reg: 4 })
	eight := f.append(0, ir.Inst{ op: .constant, imm: 8 })
	end := f.append(0, ir.Inst{ op: .add, a: sp, b: eight })
	f.append(0, ir.Inst{ op: .set_reg, a: end, reg: 4 })
	f.set_term(0, ir.Term{ kind: .ret, value: value })
	proto := Prototype{
		asserted:     true
		lifted:       true
		params:       [ProtoParam{ loc: Location{ reg: 3 }, bits: 64 }]
		reads:        asserted_registers([3])
		writes:       asserted_registers([10])
		result:       ResultShape{ kind: .value, reg: 10, bits: 64, evidence: .asserted }
		result_class: .pointer
	}
	ctx := InterfaceContext{
		site_prototypes: {
			u64(0x1004): proto
		}
	}
	apply_asserted_calls(mut f, &ctx)!
	mut frame := analyze_stack(mut f, &StackContext{})!
	ir.optimize(mut f)!
	refresh_frame(&f, mut frame)!
	mut facts := analyze_interface(mut f, &frame, &ctx)!
	type_ctx := TypeContext{
		prototype_types:      {
			u64(0x2000): PrototypeTypes{ params: [CType{ signed: false }] }
		}
		site_prototype_types: {
			u64(0x1004): PrototypeTypes{ params: [CType{ signed: true }], has_result: true, result: CType{ kind: .pointer } }
		}
	}
	types := analyze_types(&f, &frame, &facts.interface, &ctx, &type_ctx, mut facts.contract)!
	mut input := -1
	for id, inst in f.insts { if inst.op == .entry_reg && inst.reg == 3 { input = id } }
	assert input >= 0
	assert types.value(input).kind == .int_
	assert types.value(input).signed
	assert types.value(input).evidence == .asserted
	assert types.value(f.insts[loaded].a).kind == .pointer
	assert types.value(f.insts[loaded].a).evidence == .asserted
}

fn test_asserted_parameter_order_drives_emulated_custom_memcpy_calls() {
	for abi in [ir.Abi.sysv, .aapcs64] {
		destination_reg := if abi.is_arm64() { 153 } else { 10 }
		source_reg := if abi.is_arm64() { 154 } else { 3 }
		length_reg := if abi.is_arm64() { 135 } else { 8 }
		result_reg := if abi.is_arm64() { 145 } else { 11 }
		default_result := ir.result_register(abi)
		mut f := ir.new_function('custom_copy', 0x1000, abi)
		b := f.add_block(0x1000)
		site := f.add_call(ir.CallSite{ target: 0x4000 })
		call := f.append(b, ir.Inst{ op: .call, imm: u64(site), address: 0x1004 })
		f.append(b, ir.Inst{ op: .set_reg, reg: default_result, a: call })
		result := f.append(b, ir.Inst{ op: .get_reg, reg: result_reg })
		f.set_term(b, ir.Term{ kind: .ret, value: result })
		proto := Prototype{
			abi:      abi
			has_abi:  true
			asserted: true
			lifted:   true
			params:   [
				ProtoParam{ loc: Location{ reg: destination_reg }, class: .pointer },
				ProtoParam{ loc: Location{ reg: source_reg }, class: .pointer },
				ProtoParam{ loc: Location{ reg: length_reg } },
			]
			reads:    asserted_registers([destination_reg, source_reg, length_reg])
			writes:   asserted_registers([result_reg])
			result:   ResultShape{ kind: .value, reg: result_reg, bits: 64 }
		}
		ctx := InterfaceContext{
			prototypes: {
				u64(0x4000): proto
			}
		}
		apply_asserted_calls(mut f, &ctx)!
		assert f.calls[site].signature_asserted
		assert f.calls[site].parameter_regs == [destination_reg, source_reg, length_reg]
		assert f.calls[site].arg_regs != f.calls[site].parameter_regs
		registers := {
			destination_reg: u64(0x2000)
			source_reg:      u64(0x3000)
			length_reg:      u64(4)
			default_result:  u64(77)
		}
		regions := [
			ir.EmulationRegion{ address: 0x2000, size: 4, writable: true },
			ir.EmulationRegion{ address: 0x3000, size: 4, data: [u8(1), 2, 3, 4] },
		]
		mut emu := ir.new_emulator(&f, &registers, &regions)!
		emu.add_model(ir.EmulationCallModel{ target: 0x4000, kind: .memcpy })!
		emu.run(100)!
		assert emu.state.result or { panic('missing copy result') } == 0x2000
		assert emu.read_memory(0x2000, 4)! == [u8(1), 2, 3, 4]
		assert emu.state.register_known[default_result]
		assert emu.state.registers[default_result] == 77
	}
}

fn test_asserted_void_call_keeps_the_emulated_default_result_register() {
	mut f := ir.new_function('void_preserves', 0x1000, .sysv)
	b := f.add_block(0x1000)
	site := f.add_call(ir.CallSite{ target: 0x2000 })
	call := f.append(b, ir.Inst{ op: .call, imm: u64(site), address: 0x1004 })
	f.append(b, ir.Inst{ op: .set_reg, reg: 0, a: call })
	result := f.append(b, ir.Inst{ op: .get_reg, reg: 0 })
	f.set_term(b, ir.Term{ kind: .ret, value: result })
	proto := Prototype{ asserted: true, lifted: true, result: ResultShape{ kind: .void_ } }
	ctx := InterfaceContext{
		prototypes: {
			u64(0x2000): proto
		}
	}
	apply_asserted_calls(mut f, &ctx)!
	assert f.calls[site].signature_asserted && f.calls[site].parameter_regs.len == 0
	mut emu := ir.new_emulator(&f, &{
		0: u64(7)
	}, &[]ir.EmulationRegion{})!
	emu.add_model(ir.EmulationCallModel{ target: 0x2000, kind: .constant, value: 42 })!
	emu.run(100)!
	assert emu.state.result or { panic('missing preserved result') } == 7
}
