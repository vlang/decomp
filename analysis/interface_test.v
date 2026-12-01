// SPDX-License-Identifier: MIT
// Adapted regressions from fd-analysis/tests/interface.rs and format.rs.
module analysis

import ir

fn interface_function(name string, abi ir.Abi) ir.Function {
	mut f := ir.new_function(name, 0x1000, abi)
	f.add_block(0x1000)
	return f
}

fn interface_constant(mut f ir.Function, block int, value u64) int {
	return f.append(block, ir.Inst{ op: .constant, imm: value })
}

fn interface_return(mut f ir.Function, block int, value int) {
	sp := f.append(block, ir.Inst{ op: .get_reg, reg: 4 })
	eight := interface_constant(mut f, block, 8)
	end := f.append(block, ir.Inst{ op: .add, a: sp, b: eight })
	f.append(block, ir.Inst{ op: .set_reg, a: end, reg: 4 })
	f.append(block, ir.Inst{ op: .set_reg, a: value, reg: 0 })
	f.set_term(block, ir.Term{ kind: .ret, value: value })
}

fn interface_analyze(mut f ir.Function, ctx &InterfaceContext) InterfaceFacts {
	mut frame := analyze_stack(mut f, &StackContext{}) or { panic(err) }
	ir.optimize(mut f) or { panic(err) }
	refresh_frame(&f, mut frame) or { panic(err) }
	facts := analyze_interface(mut f, &frame, ctx) or { panic(err) }
	assert facts.interface.check == '', facts.interface.check
	return facts
}

fn test_interface_leaf_reads_widths_and_fills_parameter_gaps() {
	mut f := interface_function('leaf', .sysv)
	arg := f.append(0, ir.Inst{ op: .get_reg, reg: 2 })
	low := f.append(0, ir.Inst{ op: .trunc, a: arg, bits: 16 })
	value := f.append(0, ir.Inst{ op: .zext, a: low })
	interface_return(mut f, 0, value)
	facts := interface_analyze(mut f, &InterfaceContext{})
	assert facts.contract.reads.contains(2)
	assert !facts.contract.reads.contains(7)
	assert facts.contract.read_bits(.sysv, 2) == 16
	assert facts.interface.params.len == 3
	assert facts.interface.params[0].loc.reg == 7
	assert facts.interface.params[1].loc.reg == 6
	assert facts.interface.params[2].loc.reg == 2
	assert !facts.interface.params[0].used
	assert facts.interface.params[2].bits == 16
	assert facts.contract.writes.contains(0)
	assert facts.contract.preserved(all_registers()).contains(3)
	assert facts.interface.result.shape.kind == .value
	assert facts.interface.result.shape.bits == 16
	mut wrong := facts.contract
	wrong.reads.remove(2)
	mut rejected := false
	check_contract(&f, &InterfaceContext{}, &FrameInfo{}, &wrong) or { rejected = true }
	assert rejected
}

fn test_interface_partial_write_does_not_read_old_register() {
	mut f := interface_function('partial', .sysv)
	old := f.append(0, ir.Inst{ op: .get_reg, reg: 9 })
	one := f.append(0, ir.Inst{ op: .constant, bits: 8, imm: 1 })
	insert := f.append(0, ir.Inst{ op: .insert, a: old, b: one })
	low := f.append(0, ir.Inst{ op: .trunc, a: insert, bits: 8 })
	value := f.append(0, ir.Inst{ op: .zext, a: low })
	interface_return(mut f, 0, value)
	facts := interface_analyze(mut f, &InterfaceContext{})
	assert !facts.contract.reads.contains(9)
	assert facts.interface.params.len == 0
}

fn test_interface_callee_read_widths_propagate_through_wrapper() {
	mut f := interface_function('wrapper', .sysv)
	arg := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
	site := f.add_call(ir.CallSite{ target: 0x2000, args: [arg], arg_regs: [7], writes: [0] })
	value := f.append(0, ir.Inst{ op: .call, imm: u64(site) })
	interface_return(mut f, 0, value)
	mut reads := RegisterSet{}
	reads.insert(7)
	mut writes := RegisterSet{}
	writes.insert(0)
	callee := FunctionContract{ known: true, reads: reads, writes: writes, read_widths: 3, params: ParamShape{ present: 1, int_widths: 3 }, result: ResultShape{ kind: .value, reg: 0, bits: 32 } }
	ctx := InterfaceContext{
		contracts: {
			u64(0x2000): callee
		}
	}
	facts := interface_analyze(mut f, &ctx)
	assert facts.contract.read_bits(.sysv, 7) == 8
	assert facts.interface.params.len == 1 && facts.interface.params[0].bits == 8
	assert facts.interface.calls[0].callee == .summary
	assert facts.interface.args[0].bits == 8
	assert facts.interface.calls[0].result_use[0] == .forwarded
}

fn test_interface_unknown_call_prepared_prefix_is_likely_and_incomplete() {
	mut f := interface_function('prefix', .sysv)
	own := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
	prepared := interface_constant(mut f, 0, 7)
	leftover := f.append(0, ir.Inst{ op: .get_reg, reg: 2 })
	site := f.add_call(ir.CallSite{
		target:   0x2000
		args:     [own, prepared, leftover]
		arg_regs: [
			7,
			6,
			2,
		]
		writes:   [0]
	})
	value := f.append(0, ir.Inst{ op: .call, imm: u64(site) })
	interface_return(mut f, 0, value)
	facts := interface_analyze(mut f, &InterfaceContext{})
	assert facts.contract.reads.contains(7) && facts.contract.reads.contains(2)
	assert facts.interface.calls[0].guessed
	assert facts.interface.calls[0].args_len == 2
	assert facts.interface.calls[0].evidence == .likely
	assert facts.interface.params_extra.contains(7)
	assert facts.interface.params_extra.contains(2)
}

fn test_interface_printf_and_scanf_format_grammar() {
	format := '%-08.3lf|%llu|%zu|%hhx|%p|%c'
	classes := printf_arguments(&format) or { panic(err) }
	assert classes == [ValueClass.float_, .int_, .int_, .int_, .pointer, .int_]
	width := '%*.*s'
	assert printf_arguments(&width) or { panic(err) } == [ValueClass.int_, .int_, .pointer]
	scan := '%[^]x] %lf %%'
	assert scanf_arguments(&scan) or { panic(err) } == [ValueClass.pointer, .pointer]
	for bad in ['%1$d', '%Lf', '%k', 'trailing %'] {
		mut rejected := false
		printf_arguments(&bad) or { rejected = true }
		assert rejected
	}
}

fn test_interface_printf_format_narrows_only_proven_snapshot_reads() {
	mut f := interface_function('printf', .sysv)
	mut args := []int{}
	regs := [7, 6, 2, 1, 70, 74]
	for pos, reg in regs {
		value := if pos == 0 {
			interface_constant(mut f, 0, 0x5000)
		} else {
			f.append(0, ir.Inst{ op: .get_reg, reg: reg })
		}
		args << value
	}
	site := f.add_call(ir.CallSite{ target: 0x2000, args: args, arg_regs: regs.clone(), writes: [0] })
	value := f.append(0, ir.Inst{ op: .call, imm: u64(site) })
	interface_return(mut f, 0, value)
	mut reads := RegisterSet{}
	for reg in ir.candidate_argument_registers(.sysv) { reads.insert(reg) }
	mut writes := RegisterSet{}
	writes.insert(0)
	proto := Prototype{ name: 'printf', params: [ProtoParam{ loc: Location{ reg: 7 }, class: .pointer, name: 'format' }], variadic: true, rule: .printf, lifted: true, reads: reads, writes: writes, result: ResultShape{ kind: .value, reg: 0, bits: 32 } }
	ctx := InterfaceContext{
		prototypes: {
			u64(0x2000): proto
		}
		strings:    {
			u64(0x5000): '%d %s %f'
		}
	}
	facts := interface_analyze(mut f, &ctx)
	assert facts.stats.variadic_operands_removed == 2
	assert f.calls[site].arg_regs == [7, 6, 2, 70]
	assert facts.interface.calls[0].args_len == 4
	assert facts.interface.calls[0].evidence == .proven
	assert !facts.contract.reads.contains(1) && !facts.contract.reads.contains(74)
}

fn test_interface_result_demand_keeps_computation_and_weak_candidate() {
	for computation in [false, true] {
		mut f := interface_function('demand', .sysv)
		arg := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
		site := f.add_call(ir.CallSite{ target: 0x2000, args: [arg], arg_regs: [7], writes: [0] })
		call := f.append(0, ir.Inst{ op: .call, imm: u64(site) })
		mut value := call
		if computation {
			one := interface_constant(mut f, 0, 1)
			first := f.append(0, ir.Inst{ op: .bxor, a: call, b: one })
			value = f.append(0, ir.Inst{ op: .add, a: first, b: arg })
		}
		interface_return(mut f, 0, value)
		facts := interface_analyze(mut f, &InterfaceContext{ result_demand: ResultDemands{ int_result: .unused }, weak_unread_void: true })
		assert facts.interface.result.shape.kind == if computation {
			ResultKind.value
		} else {
			ResultKind.void_
		}
		if !computation {
			assert facts.interface.result.has_candidate && facts.contract.result.kind == .value
		}
	}
}

fn test_interface_win64_argument_positions_and_stack_parameter_prefix() {
	mut f := interface_function('win', .win64)
	arg := f.append(0, ir.Inst{ op: .get_reg, reg: 74 })
	sp := f.append(0, ir.Inst{ op: .get_reg, reg: 4 })
	offset := interface_constant(mut f, 0, 40)
	address := f.append(0, ir.Inst{ op: .add, a: sp, b: offset })
	load := f.append(0, ir.Inst{ op: .load, a: address })
	value := f.append(0, ir.Inst{ op: .fadd, a: arg, b: load })
	interface_return(mut f, 0, value)
	facts := interface_analyze(mut f, &InterfaceContext{})
	assert facts.interface.params.len == 5
	assert facts.interface.params[0].loc.reg == 1
	assert facts.interface.params[1].loc.reg == 74
	assert facts.interface.params[4].loc.kind == .stack
	assert facts.interface.params[4].loc.offset == 40
	assert facts.contract.stack_bytes == 8
}

fn test_interface_known_tail_summary_ignores_overwritten_register() {
	mut f := interface_function('tail', .sysv)
	arg := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
	f.append(0, ir.Inst{ op: .set_reg, a: arg, reg: 3 })
	f.set_term(0, ir.Term{ kind: .tail_call, target_address: 0x2000 })
	mut writes := RegisterSet{}
	writes.insert(0)
	writes.insert(3)
	callee := FunctionContract{ known: true, writes: writes, result: ResultShape{ kind: .value, reg: 0, bits: 64 } }
	ctx := InterfaceContext{
		contracts: {
			u64(0x2000): callee
		}
	}
	facts := interface_analyze(mut f, &ctx)
	assert !facts.contract.reads.contains(7)
	assert facts.contract.writes.contains(3)
	assert facts.stats.tail_operands_removed >= 1
}

fn test_interface_tail_call_checks_only_callee_argument_bits() {
	for bits, code in {
		8:  u32(3)
		16: u32(2)
		32: u32(1)
	} {
		mut f := interface_function('narrow_tail', .sysv)
		arg := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
		f.append(0, ir.Inst{ op: .set_reg, a: arg, reg: 7 })
		f.set_term(0, ir.Term{ kind: .tail_call, target_address: 0x2000 })
		mut reads := RegisterSet{}
		reads.insert(7)
		mut writes := RegisterSet{}
		writes.insert(0)
		mut clobbers := RegisterSet{}
		clobbers.insert(7)
		ctx := InterfaceContext{
			contracts: {
				u64(0x2000): FunctionContract{ known: true, reads: reads, writes: writes, clobbers: clobbers, read_widths: code, params: ParamShape{ present: 1, int_widths: code }, result: ResultShape{ kind: .value, reg: 0, bits: 64 } }
			}
		}
		facts := interface_analyze(mut f, &ctx)
		assert facts.contract.read_bits(.sysv, 7) == bits
		mut wrong := facts.contract
		wrong.reads.remove(7)
		mut rejected := false
		check_contract(&f, &ctx, &FrameInfo{}, &wrong) or { rejected = true }
		assert rejected, 'a narrow tail argument still reads its low bits'
	}
}

fn test_interface_tail_preserved_output_still_reads_full_width() {
	mut f := interface_function('preserved_tail', .sysv)
	arg := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
	f.append(0, ir.Inst{ op: .set_reg, a: arg, reg: 3 })
	f.set_term(0, ir.Term{ kind: .tail_call, target_address: 0x2000 })
	mut reads := RegisterSet{}
	reads.insert(7)
	mut writes := RegisterSet{}
	writes.insert(0)
	mut clobbers := RegisterSet{}
	clobbers.insert(7)
	ctx := InterfaceContext{
		contracts: {
			u64(0x2000): FunctionContract{ known: true, reads: reads, writes: writes, clobbers: clobbers, read_widths: 1, params: ParamShape{ present: 1, int_widths: 1 }, result: ResultShape{ kind: .value, reg: 0, bits: 64 } }
		}
	}
	facts := interface_analyze(mut f, &ctx)
	assert facts.contract.read_bits(.sysv, 7) == 64
	assert facts.contract.writes.contains(3)
	mut wrong := facts.contract
	wrong.read_widths = 1
	mut rejected := false
	check_contract(&f, &ctx, &FrameInfo{}, &wrong) or { rejected = true }
	assert rejected, 'tail-preserved rbx exposes the high bits of entry rdi'
}

fn test_interface_return_phi_distinguishes_preservation_from_computation() {
	for computes in [false, true] {
		mut f := interface_function('conditional_result', .sysv)
		for address in [u64(0x1010), 0x1020, 0x1030] { f.add_block(address) }
		arg := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
		zero := interface_constant(mut f, 0, 0)
		condition := f.append(0, ir.Inst{ op: .eq, bits: 1, a: arg, b: zero })
		f.set_term(0, ir.Term{ kind: .branch, cond: condition, target: 1, other: 2 })
		one := interface_constant(mut f, 1, 1)
		mut result := one
		if computes {
			old := f.append(1, ir.Inst{ op: .get_reg, reg: 0 })
			result = f.append(1, ir.Inst{ op: .add, a: old, b: one })
		}
		f.append(1, ir.Inst{ op: .set_reg, a: result, reg: 0 })
		f.set_term(1, ir.Term{ kind: .jump, target: 3 })
		f.set_term(2, ir.Term{ kind: .jump, target: 3 })
		merged := f.append(3, ir.Inst{ op: .get_reg, reg: 0 })
		interface_return(mut f, 3, merged)
		facts := interface_analyze(mut f, &InterfaceContext{})
		assert facts.contract.writes.contains(0)
		assert facts.contract.reads.contains(0) == computes
		if computes {
			mut wrong := facts.contract
			wrong.reads.remove(0)
			mut rejected := false
			check_contract(&f, &InterfaceContext{}, &FrameInfo{}, &wrong) or { rejected = true }
			assert rejected, 'a transformed phi arm reads entry rax'
		}
	}
}

fn test_intrinsic_operands_participate_in_contract_reads_and_independent_check() {
	for pure in [true, false] {
		mut f := interface_function('intrinsic_reads', .sysv)
		left := f.append(0, ir.Inst{ op: .get_reg, reg: 7 })
		right := f.append(0, ir.Inst{ op: .get_reg, reg: 6 })
		site := f.add_intrinsic(ir.IntrinsicSite{
			name:        if pure { 'pdep' } else { 'observable' }
			args:        [
				left,
				right,
			]
			result_bits: [64]
			pure:        pure
		})
		token := f.append(0, ir.Inst{ op: .intrinsic, imm: u64(site) })
		projected := f.append(0, ir.Inst{ op: .intrinsic_result, a: token, imm: 0 })
		value := if pure { projected } else { interface_constant(mut f, 0, 0) }
		interface_return(mut f, 0, value)
		facts := interface_analyze(mut f, &InterfaceContext{})
		assert facts.contract.reads.contains(7) && facts.contract.reads.contains(6)
		assert facts.contract.read_bits(.sysv, 7) == 64
		assert facts.interface.params.len == 2
		mut wrong := facts.contract
		wrong.reads.remove(7)
		mut rejected := false
		check_contract(&f, &InterfaceContext{}, &FrameInfo{}, &wrong) or { rejected = true }
		assert rejected
	}
}

fn test_arm64_tail_stack_pointer_observes_full_argument_width() {
	for abi in [ir.Abi.aapcs64, .darwin_arm64, .windows_arm64] {
		for callee_bits in [0, 32] {
			mut f := interface_function('tail_stack_pointer', abi)
			reg := ir.argument_registers(abi)[0]
			arg := f.append(0, ir.Inst{ op: .get_reg, reg: reg })
			f.append(0, ir.Inst{ op: .set_reg, reg: ir.stack_register(abi), a: arg })
			f.set_term(0, ir.Term{ kind: .tail_call, target_address: 0x2000 })
			ir.build_ssa(mut f)!
			mut callee_reads := RegisterSet{}
			if callee_bits > 0 { callee_reads.insert(reg) }
			ctx := InterfaceContext{
				contracts: {
					u64(0x2000): FunctionContract{ known: true, reads: callee_reads, read_widths: 1 }
				}
			}
			mut reads := RegisterSet{}
			reads.insert(reg)
			correct := FunctionContract{ known: true, reads: reads }
			check_contract(&f, &ctx, &FrameInfo{}, &correct)!
			// Passing x0 as SP observes every bit, independently of the
			// callee's ordinary argument read set and width.
			wrong := FunctionContract{ known: true, reads: callee_reads, read_widths: 1 }
			mut diagnostic := ''
			check_contract(&f, &ctx, &FrameInfo{}, &wrong) or { diagnostic = err.msg() }
			assert diagnostic.contains('entry x0 has an observable use beyond the contract read set/width'), '${abi}, callee reads ${callee_bits} bits: ${diagnostic}'
		}
	}
}
