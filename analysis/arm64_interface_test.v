// vtest vflags: -ownership
// Exact stack locations must survive packed Darwin and AAPCS64 HFA layouts.
module analysis

import ir

fn arm64_interface_function(name string, abi ir.Abi) ir.Function {
	mut f := ir.new_function(name, 0x1000, abi)
	f.add_block(0x1000)
	return f
}

fn arm64_interface_address(mut f ir.Function, sp int, offset i64) int {
	value := f.append(0, ir.Inst{ op: .constant, imm: u64(offset) })
	return f.append(0, ir.Inst{ op: .add, a: sp, b: value })
}

fn arm64_interface_facts(mut f ir.Function, ctx &InterfaceContext) InterfaceFacts {
	mut frame := analyze_stack(mut f, &StackContext{}) or { panic(err) }
	ir.optimize(mut f) or { panic(err) }
	refresh_frame(&f, mut frame) or { panic(err) }
	facts := analyze_interface(mut f, &frame, ctx) or { panic(err) }
	assert facts.interface.check == '', facts.interface.check
	return facts
}

fn arm64_stack_callee(abi ir.Abi, bytes int) InterfaceFacts {
	mut f := arm64_interface_function('packed_callee', abi)
	sp := f.append(0, ir.Inst{ op: .get_reg, reg: ir.stack_register(abi) })
	left := f.append(0, ir.Inst{ op: .load, bits: bytes * 8, a: sp })
	right_address := arm64_interface_address(mut f, sp, bytes)
	right := f.append(0, ir.Inst{ op: .load, bits: bytes * 8, a: right_address })
	a := f.append(0, ir.Inst{ op: .zext, a: left })
	b := f.append(0, ir.Inst{ op: .zext, a: right })
	value := f.append(0, ir.Inst{ op: .add, a: a, b: b })
	f.append(0, ir.Inst{ op: .set_reg, reg: ir.result_register(abi), a: value })
	f.set_term(0, ir.Term{ kind: .ret, value: value })
	return arm64_interface_facts(mut f, &InterfaceContext{})
}

fn test_arm64_stack_parameters_keep_actual_offsets_and_widths() {
	for bytes in [1, 4] {
		abi := if bytes == 1 { ir.Abi.darwin_arm64 } else { ir.Abi.aapcs64 }
		facts := arm64_stack_callee(abi, bytes)
		stack := facts.interface.params.filter(it.loc.kind == .stack)
		assert stack.len == 2
		assert stack[0].loc.offset == 0 && stack[1].loc.offset == bytes
		assert stack[0].bits == bytes * 8 && stack[1].bits == bytes * 8
		shape := facts.contract.params
		assert shape.stack_exact && shape.stack_slots == 2
		assert shape.stack_offset(abi, 0) == 0 && shape.stack_offset(abi, 1) == bytes
		assert shape.stack_width(0) == bytes * 8 && shape.stack_width(1) == bytes * 8
		assert shape.stack_unread == 0
		assert facts.contract.stack_bytes == u32(bytes * 2)
	}
}

fn test_arm64_summary_calls_recover_adjacent_narrow_stack_stores() {
	for bytes in [1, 4] {
		abi := if bytes == 1 { ir.Abi.darwin_arm64 } else { ir.Abi.aapcs64 }
		callee := arm64_stack_callee(abi, bytes)
		mut f := arm64_interface_function('packed_caller', abi)
		sp := f.append(0, ir.Inst{ op: .get_reg, reg: ir.stack_register(abi) })
		area := arm64_interface_address(mut f, sp, -16)
		f.append(0, ir.Inst{ op: .set_reg, reg: ir.stack_register(abi), a: area })
		left := f.append(0, ir.Inst{ op: .constant, bits: bytes * 8, imm: 17 })
		right := f.append(0, ir.Inst{ op: .constant, bits: bytes * 8, imm: 34 })
		f.append(0, ir.Inst{ op: .store, bits: bytes * 8, a: area, b: left })
		next := arm64_interface_address(mut f, area, bytes)
		f.append(0, ir.Inst{ op: .store, bits: bytes * 8, a: next, b: right })
		site := f.add_call(ir.CallSite{ target: 0x2000, writes: [ir.result_register(abi)] })
		value := f.append(0, ir.Inst{ op: .call, imm: u64(site) })
		f.append(0, ir.Inst{ op: .set_reg, reg: ir.stack_register(abi), a: sp })
		f.append(0, ir.Inst{ op: .set_reg, reg: ir.result_register(abi), a: value })
		f.set_term(0, ir.Term{ kind: .ret, value: value })
		ctx := InterfaceContext{
			contracts: {
				u64(0x2000): callee.contract
			}
		}
		facts := arm64_interface_facts(mut f, &ctx)
		args := facts.interface.args.filter(it.loc.kind == .stack)
		assert args.len == 2
		assert args[0].loc.offset == 0 && args[1].loc.offset == bytes
		assert args[0].bits == bytes * 8 && args[1].bits == bytes * 8
		assert constant(&f, args[0].value)? == 17
		assert constant(&f, args[1].value)? == 34
	}
}

fn test_arm64_tail_stack_input_recovery_accepts_narrow_loads() {
	frame := FrameInfo{
		inputs:     [StackInput{ offset: 0, size: 1, load: 7 },
			StackInput{ offset: 1, size: 1, load: 9 }]
		tail_calls: [CallFrame{ inst: -1, block: 0, sp_known: true }]
	}
	empty := ''
	left := stack_argument_width(&frame, -1, 0, 0, &empty, .darwin_arm64, 8)
	right := stack_argument_width(&frame, -1, 0, 1, &empty, .darwin_arm64, 8)
	assert left.value == 7 && right.value == 9
	assert left.bits == 8 && right.bits == 8
}
