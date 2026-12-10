// SPDX-License-Identifier: MIT
// AArch64 uses a separate register bank and preserves the common checked IR.
module lift

import discover
import image
import ir
import x86

fn arm64_function(img &image.Image, program &discover.Program, graph &discover.Function, options &Options) !ir.Function {
	abi := if options.has_abi {
		options.abi
	} else {
		image_call_abi(img)
	}
	mut f := ir.new_function(if graph.c_name.len > 0 {
		graph.c_name.clone()
	} else {
		discover.identifier(&graph.name)
	}, graph.address, abi)
	mut integer_written := false
	mut vector_written := false
	for ins in graph.instructions {
		integer_written = integer_written || ins.write_regs.contains(x86.arm_x0)
		vector_written = vector_written || ins.write_regs.contains(x86.arm_v0)
	}
	result_root := if options.result_reg >= 0 {
		options.result_reg
	} else if !integer_written && vector_written {
		x86.arm_v0
	} else {
		x86.arm_x0
	}
	mut recovered_calls := map[u64]u64{}
	mut recovered_slots := map[u64]u64{}
	mut asserted_targets := map[u64]bool{}
	for call in graph.calls {
		if call.target != 0 || call.targets.len > 0 { recovered_calls[call.address] = call.target }
		if call.slot != 0 { recovered_slots[call.address] = call.slot }
		if call.targets.len > 0 { asserted_targets[call.address] = true }
	}
	mut blocks := map[u64]int{}
	for b in graph.blocks { blocks[b.address] = f.add_block(b.address) }
	mut external := []u64{}
	for b in graph.blocks {
		for edge in b.edges {
			if edge.target !in blocks {
				blocks[edge.target] = f.add_block(edge.target)
				external << edge.target
			}
		}
	}
	if graph.address in blocks { f.entry = blocks[graph.address] }
	for bi in 0 .. graph.blocks.len {
		block := &graph.blocks[bi]
		for id in block.instructions {
			ins := &graph.instructions[id]
			if ins.is_terminator() { continue }
			if ins.flow in [.call, .indirect_call] {
				arm64_call(mut f, bi, img, program, ins, recovered_calls[ins.address] or { ins.target }, recovered_slots[ins.address] or { u64(0) }, false, asserted_targets[ins.address])
			} else if !lift_arm64_instruction(mut f, bi, ins) {
				unknown(mut f, bi, ins)
			}
		}
		if block.instructions.len == 0 {
			f.set_term(bi, ir.Term{ kind: .invalid })
			continue
		}
		last := &graph.instructions[block.instructions.last()]
		// Resolved transfers still authenticate the original pointer.
		if arm64_authenticated_transfer(last) && block.end in [.ret, .jump] {
			arm64_authentication(mut f, bi, last, false)
		}
		match block.end {
			.ret {
				// RET reads the link register; it does not pop or adjust SP.
				record_return_parts(mut f, bi, last.address, &options.result_parts)
				value := read_root(mut f, bi, result_root, 64, last.address)
				f.set_term(bi, ir.Term{ kind: .ret, value: value, address: last.address })
			}
			.jump, .fallthrough {
				if block.edges.len > 0 && block.edges[0].target in blocks {
					f.set_term(bi, ir.Term{ kind: .jump, target: blocks[block.edges[0].target], address: last.address })
				} else {
					f.set_term(bi, ir.Term{ kind: .invalid, address: last.address })
				}
			}
			.branch {
				cond := arm64_branch_condition(mut f, bi, last)
				if block.edges.len == 2 && block.edges[0].target in blocks && block.edges[1].target in blocks {
					f.set_term(bi, ir.Term{ kind: .branch, cond: cond, target: blocks[block.edges[0].target], other: blocks[block.edges[1].target], address: last.address })
				} else {
					f.set_term(bi, ir.Term{ kind: .invalid, cond: cond, address: last.address })
				}
			}
			.tail_call {
				if last.flow in [.jump, .indirect_jump] {
					arm64_call(mut f, bi, img, program, last, recovered_calls[last.address] or { last.target }, recovered_slots[last.address] or { u64(0) }, true, asserted_targets[last.address])
				} else if block.edges.len > 0 {
					arm64_external_tail(mut f, bi, img, program, block.edges[0].target, last.address)
				} else {
					f.set_term(bi, ir.Term{ kind: .invalid, address: last.address })
				}
			}
			.indirect_jump {
				value := if arm64_authenticated_transfer(last) {
					arm64_authentication(mut f, bi, last, true)
				} else if last.visible_count > 0 {
					arm64_read_operand(mut f, bi, &last.operands[0], 64, last.address)
				} else {
					-1
				}
				mut dispatch := bi
				if value >= 0 {
					for edge in block.edges {
						if edge.target !in blocks { continue }
						candidate := constant(mut f, dispatch, edge.target, 64, last.address)
						matches := binary(mut f, dispatch, .eq, value, candidate, 1, last.address)
						fallback := synthetic_block(mut f)
						f.set_term(dispatch, ir.Term{ kind: .branch, cond: matches, target: blocks[edge.target], other: fallback, address: last.address })
						dispatch = fallback
					}
				}
				if value >= 0 && complete_asserted_dispatch(block, &blocks) {
					f.set_term(dispatch, ir.Term{ kind: .unreachable, address: last.address, note: f.add_note(block.assertion.clone()) })
				} else {
					f.set_term(dispatch, ir.Term{
						kind:    .indirect_jump
						value:   value
						address: last.address
						note:    if block.override_targets {
							f.add_note(block.assertion.clone())
						} else {
							-1
						}
					})
				}
			}
			.trap {
				f.set_term(bi, ir.Term{ kind: .trap, address: last.address, note: f.add_note(last.text.clone()) })
			}
			.noreturn { f.set_term(bi, ir.Term{ kind: .unreachable, address: last.address }) }
			.invalid { f.set_term(bi, ir.Term{ kind: .invalid, address: last.address }) }
		}
	}
	for target in external {
		block := blocks[target]
		if img.is_executable(target) {
			arm64_external_tail(mut f, block, img, program, target, target)
		} else {
			f.set_term(block, ir.Term{ kind: .invalid, address: target })
		}
	}
	apply_discovery_assertions(mut f, graph)
	return f
}

fn arm64_external_tail(mut f ir.Function, block int, img &image.Image, program &discover.Program, target u64, address u64) {
	abi := image_call_abi(img)
	args := arm64_call_arguments(mut f, block, address, abi)
	site := f.add_call(ir.CallSite{ target: target, name: callee_name(program, img, target, 0), args: args, arg_regs: ir.call_input_registers(abi), writes: ir.caller_saved_registers(abi), abi: abi, has_abi: true })
	f.set_term(block, ir.Term{ kind: .tail_call, target_address: target, site: site, address: address })
}

fn arm64_call(mut f ir.Function, block int, img &image.Image, program &discover.Program, ins &x86.Instruction, target u64, recovered_slot u64, tail bool, asserted_target bool) {
	slot := if asserted_target {
		u64(0)
	} else {
		ins.constant_memory_address() or { recovered_slot }
	}
	name := callee_name(program, img, target, slot)
	has_indirect_target := !ins.has_target && target == 0 && name.len == 0 && ins.visible_count > 0
	indirect := if arm64_authenticated_transfer(ins) {
		arm64_authentication(mut f, block, ins, has_indirect_target)
	} else if has_indirect_target {
		arm64_read_operand(mut f, block, &ins.operands[0], 64, ins.address)
	} else {
		-1
	}
	abi := image_call_abi(img)
	args := arm64_call_arguments(mut f, block, ins.address, abi)
	site := f.add_call(ir.CallSite{ name: name, target: target, slot: slot, indirect: indirect, args: args, arg_regs: ir.call_input_registers(abi), writes: ir.caller_saved_registers(abi), likely: true, abi: abi, has_abi: true })
	if tail {
		f.set_term(block, ir.Term{ kind: .tail_call, value: indirect, target_address: target, site: site, address: ins.address })
		return
	}
	// BL/BLR supplies the return link before entering the callee. The ABI then
	// leaves x30 caller-saved: a valid callee can return through another register.
	set_root(mut f, block, x86.arm_x0 + 30, constant(mut f, block, ins.next_address(), 64, ins.address), 64, ins.address)
	value := f.append(block, ir.Inst{ op: .call, bits: 64, imm: u64(site), address: ins.address })
	set_root(mut f, block, x86.arm_x0, value, 64, ins.address)
}

fn arm64_call_arguments(mut f ir.Function, block int, address u64, abi ir.Abi) []int {
	mut args := []int{}
	for reg in ir.call_input_registers(abi) { args << read_root(mut f, block, reg, 64, address) }
	return args
}

fn arm64_read_register(mut f ir.Function, block int, reg x86.Register, address u64) int {
	if reg in [.xzr, .wzr] { return constant(mut f, block, 0, reg.width(), address) }
	if reg.root() < 0 { return f.append(block, ir.Inst{ op: .undef, bits: 64, address: address }) }
	value := read_root(mut f, block, reg.root(), 64, address)
	return fit(mut f, block, value, if reg.width() > 64 { 64 } else { reg.width() }, false, address)
}

fn arm64_extend(mut f ir.Function, block int, value int, kind x86.ExtendKind, bits int, address u64) int {
	width := match kind {
		.uxtb, .sxtb { 8 }
		.uxth, .sxth { 16 }
		.uxtw, .sxtw { 32 }
		else { 64 }
	}
	if kind == .none { return fit(mut f, block, value, bits, false, address) }
	low := fit(mut f, block, value, width, false, address)
	return fit(mut f, block, low, bits, kind in [.sxtb, .sxth, .sxtw, .sxtx], address)
}

fn arm64_read_operand(mut f ir.Function, block int, operand &x86.Operand, bits int, address u64) int {
	mut value := match operand.kind {
		.reg { arm64_read_register(mut f, block, operand.reg, address) }
		.imm { constant(mut f, block, operand.immediate, bits, address) }
		else { f.append(block, ir.Inst{ op: .undef, bits: bits, address: address }) }
	}
	value = arm64_extend(mut f, block, value, operand.extend, bits, address)
	if operand.shift > 0 {
		op := match operand.shift_kind {
			.lsr { ir.Op.lshr }
			.asr { ir.Op.ashr }
			.ror { ir.Op.ror }
			else { ir.Op.shl }
		}
		value = binary(mut f, block, op, value, constant(mut f, block, u64(operand.shift), bits, address), bits, address)
	}
	return value
}

fn arm64_write_register(mut f ir.Function, block int, reg x86.Register, value int, address u64) {
	if reg in [.xzr, .wzr] || reg.root() < 0 { return }
	bits := if reg.width() > 64 { 64 } else { reg.width() }
	low := fit(mut f, block, value, bits, false, address)
	set_root(mut f, block, reg.root(), fit(mut f, block, low, 64, false, address), 64, address)
	if reg.root() >= x86.arm_v0 && reg.root() < x86.arm_fpcr {
		set_root(mut f, block, reg.root() + 1, constant(mut f, block, 0, 64, address), 64, address)
	}
}

fn arm64_condition(mut f ir.Function, block int, cc int, address u64) int {
	if cc < 0 || cc > 15 {
		return f.append(block, ir.Inst{ op: .undef, bits: 1, address: address })
	}
	mut cond := match cc / 2 {
		0 { read_root(mut f, block, x86.arm_z, 1, address) }
		1 { read_root(mut f, block, x86.arm_c, 1, address) }
		2 { read_root(mut f, block, x86.arm_n, 1, address) }
		3 { read_root(mut f, block, x86.arm_v, 1, address) }
		4 {
			c := read_root(mut f, block, x86.arm_c, 1, address)
			z := read_root(mut f, block, x86.arm_z, 1, address)
			binary(mut f, block, .band, c, unary(mut f, block, .bit_not, z, 1, address), 1, address)
		}
		5 {
			n := read_root(mut f, block, x86.arm_n, 1, address)
			v := read_root(mut f, block, x86.arm_v, 1, address)
			binary(mut f, block, .eq, n, v, 1, address)
		}
		6 {
			n := read_root(mut f, block, x86.arm_n, 1, address)
			v := read_root(mut f, block, x86.arm_v, 1, address)
			z := read_root(mut f, block, x86.arm_z, 1, address)
			ge := binary(mut f, block, .eq, n, v, 1, address)
			binary(mut f, block, .band, ge, unary(mut f, block, .bit_not, z, 1, address), 1, address)
		}
		else { constant(mut f, block, 1, 1, address) }
	}
	if cc & 1 != 0 && cc != 15 { cond = unary(mut f, block, .bit_not, cond, 1, address) }
	return cond
}

fn arm64_branch_condition(mut f ir.Function, block int, ins &x86.Instruction) int {
	if ins.mnemonic in ['cbz', 'cbnz', 'tbz', 'tbnz'] && ins.visible_count >= 2 {
		a := arm64_read_operand(mut f, block, &ins.operands[0], ins.operands[0].width, ins.address)
		value := if ins.mnemonic in ['tbz', 'tbnz'] {
			f.append(block, ir.Inst{ op: .extract, bits: 1, a: a, imm: ins.operands[1].immediate, address: ins.address })
		} else {
			a
		}
		zero := constant(mut f, block, 0, f.insts[value].bits, ins.address)
		return binary(mut f, block, if ins.mnemonic in ['cbz', 'tbz'] { ir.Op.eq } else { ir.Op.ne }, value, zero, 1, ins.address)
	}
	return arm64_condition(mut f, block, ins.arm_condition, ins.address)
}
