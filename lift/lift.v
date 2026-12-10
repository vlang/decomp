// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
// x86-64 register-form lifter. Unsupported semantics are explicit bounded effects.
module lift

import discover
import image
import ir
import x86

pub fn function(img &image.Image, program &discover.Program, graph &discover.Function) !ir.Function {
	return function_with(img, program, graph, &Options{})
}

pub fn static_function(img &image.Image, program &discover.Program, graph &discover.Function) !ir.Function {
	return function_with(img, program, graph, &Options{ immutable_tables: true })
}

pub struct Options {
pub:
	abi     ir.Abi
	has_abi bool
	// The static pipeline can use the same immutable-image premise as load folding.
	immutable_tables bool
	// Debug metadata or an analyst signature can identify scalar result storage.
	result_reg   int = -1
	result_parts []int
}

fn record_return_parts(mut f ir.Function, block int, address u64, regs &[]int) {
	for reg in regs {
		if reg >= 0 && reg < ir.register_count && ir.register_bits(reg) == 64 {
			_ = read_root(mut f, block, reg, 64, address)
		}
	}
}

// A function's entry convention does not determine its unknown callees.
// Outgoing calls begin with the image convention and are refined per call.
fn image_call_abi(img &image.Image) ir.Abi {
	if img.arch != .aarch64 { return if img.abi == .win64 { .win64 } else { .sysv } }
	return if img.abi == .darwin_arm64 {
		.darwin_arm64
	} else if img.abi in [.windows_arm64, .win64] {
		.windows_arm64
	} else {
		.aapcs64
	}
}

pub fn function_with(img &image.Image, program &discover.Program, graph &discover.Function, options &Options) !ir.Function {
	if options.has_abi && options.abi.is_arm64() != (img.arch == .aarch64) {
		return error('calling convention does not match the image architecture')
	}
	if options.result_reg >= 0 && !ir.valid_storage_register(options.result_reg, img.arch == .aarch64) {
		return error('invalid result storage register')
	}
	if img.arch == .aarch64 { return arm64_function(img, program, graph, options) }
	call_abi := image_call_abi(img)
	mut f := ir.new_function(if graph.c_name.len > 0 {
		graph.c_name.clone()
	} else {
		discover.identifier(&graph.name)
	}, graph.address, if options.has_abi { options.abi } else { call_abi })
	result_root := if options.result_reg >= 0 {
		options.result_reg
	} else {
		result_register(graph)
	}
	mut recovered_calls := map[u64]u64{}
	mut asserted_targets := map[u64]bool{}
	for call in graph.calls {
		if call.target != 0 || call.targets.len > 0 { recovered_calls[call.address] = call.target }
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
		mut current := bi
		plan := if options.immutable_tables {
			plan_switch(img, graph, block, &blocks)
		} else {
			SwitchLoad{}
		}
		mut selector := -1
		for id in block.instructions {
			ins := &graph.instructions[id]
			if id == plan.instruction {
				selector = lift_switch_selector(mut f, current, &ins.operands[plan.operand], &graph.tables[block.table], ins.address)
			}
			if ins.is_terminator() { continue }
			if next := lift_string(mut f, current, ins) {
				current = next
				continue
			}
			if ins.flow in [.call, .indirect_call] {
				lift_call(mut f, current, img, program, ins, recovered_calls[ins.address] or { ins.target }, false, asserted_targets[ins.address])
			} else if !lift_instruction(mut f, current, ins) {
				unknown(mut f, current, ins)
			}
		}
		if block.instructions.len == 0 {
			f.set_term(current, ir.Term{ kind: .invalid })
			continue
		}
		last := &graph.instructions[block.instructions.last()]
		match block.end {
			.ret {
				sp := read_root(mut f, current, 4, 64, last.address)
				adjustment := u64(8) + if last.visible_count > 0 && last.operands[0].kind == .imm {
					last.operands[0].immediate & 0xffff
				} else {
					u64(0)
				}
				size := constant(mut f, current, adjustment, 64, last.address)
				next_sp := binary(mut f, current, .add, sp, size, 64, last.address)
				set_root(mut f, current, 4, next_sp, 64, last.address)
				record_return_parts(mut f, current, last.address, &options.result_parts)
				result := read_root(mut f, current, result_root, 64, last.address)
				f.set_term(current, ir.Term{ kind: .ret, value: result, address: last.address })
			}
			.jump, .fallthrough {
				if block.edges.len > 0 && block.edges[0].target in blocks {
					f.set_term(current, ir.Term{ kind: .jump, target: blocks[block.edges[0].target], address: last.address })
				} else {
					f.set_term(current, ir.Term{ kind: .invalid, address: last.address })
				}
			}
			.branch {
				cond := branch_condition(mut f, current, last)
				if block.edges.len == 2 && block.edges[0].target in blocks && block.edges[1].target in blocks {
					f.set_term(current, ir.Term{ kind: .branch, cond: cond, target: blocks[block.edges[0].target], other: blocks[block.edges[1].target], address: last.address })
				} else {
					note := f.add_note('conditional transfer outside the recovered graph: ${last.text}')
					f.set_term(current, ir.Term{ kind: .invalid, cond: cond, address: last.address, note: note })
				}
			}
			.tail_call {
				if last.flow in [.jump, .indirect_jump] {
					lift_call(mut f, current, img, program, last, recovered_calls[last.address] or { last.target }, true, asserted_targets[last.address])
				} else if block.edges.len > 0 {
					target := block.edges[0].target
					args := call_arguments(mut f, current, last.address, call_abi)
					site := f.add_call(ir.CallSite{ target: target, name: callee_name(program, img, target, 0), args: args, arg_regs: ir.candidate_argument_registers(call_abi), writes: ir.caller_saved_registers(call_abi), abi: call_abi, has_abi: true })
					f.set_term(current, ir.Term{ kind: .tail_call, target_address: target, site: site, address: last.address })
				} else {
					f.set_term(current, ir.Term{ kind: .invalid, address: last.address })
				}
			}
			.indirect_jump {
				if selector >= 0 {
					lift_proven_switch(mut f, current, selector, &graph.tables[block.table], &blocks, last.address)
					continue
				}
				value := if last.visible_count > 0 {
					read_operand(mut f, current, &last.operands[0], 64, last.address)
				} else {
					-1
				}
				mut dispatch := current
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
				// Discovery proves exhaustive selectors only for immutable tables.
				// Preserve that proof instead of inventing an unknown continuation,
				// which otherwise hides valid parameter and return-value facts.
				if value >= 0 && complete_asserted_dispatch(block, &blocks) {
					f.set_term(dispatch, ir.Term{ kind: .unreachable, address: last.address, note: f.add_note(block.assertion.clone()) })
				} else if value >= 0 && complete_table_dispatch(img, graph, block, last.address, &blocks) {
					f.set_term(dispatch, ir.Term{ kind: .unreachable, address: last.address })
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
				f.set_term(current, ir.Term{ kind: .trap, address: last.address, note: f.add_note(last.text.clone()) })
			}
			.noreturn { f.set_term(current, ir.Term{ kind: .unreachable, address: last.address }) }
			.invalid { f.set_term(current, ir.Term{ kind: .invalid, address: last.address }) }
		}
	}
	for target in external {
		block := blocks[target]
		if !img.is_executable(target) {
			f.set_term(block, ir.Term{ kind: .invalid, address: target })
			continue
		}
		args := call_arguments(mut f, block, target, call_abi)
		site := f.add_call(ir.CallSite{ target: target, name: callee_name(program, img, target, 0), args: args, arg_regs: ir.candidate_argument_registers(call_abi), writes: ir.caller_saved_registers(call_abi), abi: call_abi, has_abi: true })
		f.set_term(block, ir.Term{ kind: .tail_call, target_address: target, site: site, address: target })
	}
	apply_discovery_assertions(mut f, graph)
	return f
}

fn complete_asserted_dispatch(block &discover.Block, blocks &map[u64]int) bool {
	if !block.override_targets || !block.targets_complete || block.edges.len == 0 || block.dangling {
		return false
	}
	for edge in block.edges { if edge.target !in blocks { return false } }
	return true
}

fn apply_discovery_assertions(mut f ir.Function, graph &discover.Function) {
	mut assertions := map[u64]int{}
	for index, call in graph.calls {
		if call.asserted || call.return_asserted { assertions[call.address] = index }
	}
	for id in 0 .. f.insts.len {
		inst := f.insts[id]
		if inst.op != .call || inst.address !in assertions { continue }
		call := &graph.calls[assertions[inst.address]]
		site := int(inst.imm)
		f.calls[site].asserted = true
		f.calls[site].provenance = call.assertion.clone()
		f.insts[id].note = f.add_note(call.assertion.clone())
		if call.targets.len > 0 {
			f.calls[site].slot = call.slot
			f.calls[site].target = call.target
			if call.target == 0 { f.calls[site].name = '' }
		}
		if call.return_asserted || call.targets.len > 0 {
			f.calls[site].return_asserted = true
			f.calls[site].no_return = call.noreturn
		}
	}
	for block in 0 .. f.blocks.len {
		t := f.blocks[block].term
		if t.kind != .tail_call || t.site < 0 || t.address !in assertions { continue }
		call := &graph.calls[assertions[t.address]]
		f.calls[t.site].asserted = true
		f.calls[t.site].provenance = call.assertion.clone()
		f.blocks[block].term.note = f.add_note(call.assertion.clone())
		if call.targets.len > 0 {
			f.calls[t.site].slot = call.slot
			f.calls[t.site].target = call.target
			f.blocks[block].term.target_address = call.target
			if call.target == 0 { f.calls[t.site].name = '' }
		}
		if call.return_asserted || call.targets.len > 0 {
			f.calls[t.site].return_asserted = true
			f.calls[t.site].no_return = call.noreturn
		}
	}
}

fn complete_table_dispatch(img &image.Image, graph &discover.Function, block &discover.Block, jump u64, blocks &map[u64]int) bool {
	if block.table < 0 || block.table >= graph.tables.len || block.dangling || block.unknown_flow {
		return false
	}
	table := &graph.tables[block.table]
	if table.asserted || !table.bound_proven || table.jump != jump || table.targets.len == 0 || table.targets.len != block.edges.len || table.extents.len == 0 {
		return false
	}
	for index, target in table.targets {
		if target !in blocks || block.edges[index].kind != 'table' || block.edges[index].target != target {
			return false
		}
	}
	for extent in table.extents {
		if extent.end <= extent.start { return false }
		mut address := extent.start
		for address < extent.end {
			mapping := img.mapping_at(address) or { return false }
			if !mapping.readable || (mapping.writable && !mapping.relro) { return false }
			span := img.file_span(address) or { return false }
			if span.size <= 0 { return false }
			remaining := extent.end - address
			address += if remaining < u64(span.size) { remaining } else { u64(span.size) }
		}
		// Imports and resolver-backed slots are runtime data even in RELRO.
		low := if extent.start >= 7 { extent.start - 7 } else { u64(0) }
		for imported in img.imports {
			if imported.slot != 0 && imported.slot >= low && imported.slot < extent.end {
				return false
			}
		}
		for pointer in img.pointers {
			if pointer.ifunc && pointer.slot >= low && pointer.slot < extent.end {
				return false
			}
		}
	}
	return true
}

fn synthetic_block(mut f ir.Function) int {
	mut address := ~u64(0) - u64(f.blocks.len)
	for {
		mut used := false
		for block in f.blocks {
			if block.address == address {
				used = true
				break
			}
		}
		if !used { return f.add_block(address) }
		address--
	}
	return -1
}

fn branch_condition(mut f ir.Function, block int, ins &x86.Instruction) int {
	if ins.mnemonic in ['loop', 'loope', 'loopne', 'loopz', 'loopnz'] {
		reg := if ins.address_width == 32 { x86.Register.ecx } else { x86.Register.rcx }
		bits := reg.width()
		old := read_register(mut f, block, reg, ins.address)
		one := constant(mut f, block, 1, bits, ins.address)
		value := binary(mut f, block, .sub, old, one, bits, ins.address)
		write_operand(mut f, block, &x86.Operand{ kind: .reg, reg: reg, width: bits }, value, ins.address)
		zero := constant(mut f, block, 0, bits, ins.address)
		mut cond := binary(mut f, block, .ne, value, zero, 1, ins.address)
		if ins.mnemonic != 'loop' {
			zf := read_root(mut f, block, 19, 1, ins.address)
			flag := if ins.mnemonic in ['loopne', 'loopnz'] {
				unary(mut f, block, .bit_not, zf, 1, ins.address)
			} else {
				zf
			}
			cond = binary(mut f, block, .band, cond, flag, 1, ins.address)
		}
		return cond
	}
	return condition(mut f, block, &ins.mnemonic, ins.address)
}

fn constant(mut f ir.Function, block int, value u64, bits int, address u64) int {
	return f.append(block, ir.Inst{ op: .constant, bits: bits, imm: value, address: address })
}

fn unary(mut f ir.Function, block int, op ir.Op, a int, bits int, address u64) int {
	return f.append(block, ir.Inst{ op: op, bits: bits, a: a, address: address })
}

fn binary(mut f ir.Function, block int, op ir.Op, a int, b int, bits int, address u64) int {
	return f.append(block, ir.Inst{ op: op, bits: bits, a: a, b: b, address: address })
}

fn select_value(mut f ir.Function, block int, cond int, yes int, no int, bits int, address u64) int {
	return f.append(block, ir.Inst{ op: .select, bits: bits, a: cond, b: yes, c: no, address: address })
}

fn read_root(mut f ir.Function, block int, reg int, bits int, address u64) int {
	return f.append(block, ir.Inst{ op: .get_reg, reg: reg, bits: bits, address: address })
}

fn set_root(mut f ir.Function, block int, reg int, value int, bits int, address u64) {
	f.append(block, ir.Inst{ op: .set_reg, reg: reg, a: value, bits: bits, address: address })
}

fn read_register(mut f ir.Function, block int, reg x86.Register, address u64) int {
	root := reg.root()
	if root < 0 || reg.width() > 64 {
		return f.append(block, ir.Inst{ op: .undef, bits: 64, address: address })
	}
	value := read_root(mut f, block, root, if root in [16, 17, 18, 19, 20, 21, 22] { 1 } else { 64 }, address)
	if reg.width() == 64 && reg.low_bit() == 0 { return value }
	return f.append(block, ir.Inst{ op: .extract, a: value, bits: reg.width(), imm: u64(reg.low_bit()), address: address })
}

fn fit(mut f ir.Function, block int, value int, bits int, signed bool, address u64) int {
	if value < 0 { return value }
	from := f.insts[value].bits
	if from == bits { return value }
	return unary(mut f, block, if from > bits {
		ir.Op.trunc
	} else if signed {
		ir.Op.sext
	} else {
		ir.Op.zext
	}, value, bits, address)
}

fn memory_address(mut f ir.Function, block int, operand &x86.Operand, address u64) int {
	m := &operand.mem
	mut result := if m.has_absolute || m.has_constant_offset {
		constant(mut f, block, m.absolute, 64, address)
	} else {
		mut base := constant(mut f, block, u64(m.displacement), 64, address)
		if m.base != .none {
			value := read_register(mut f, block, m.base, address)
			base = binary(mut f, block, .add, base, fit(mut f, block, value, 64, false, address), 64, address)
		}
		if m.index != .none {
			index := read_register(mut f, block, m.index, address)
			scale := constant(mut f, block, u64(m.scale), 64, address)
			product := binary(mut f, block, .mul, fit(mut f, block, index, 64, false, address), scale, 64, address)
			base = binary(mut f, block, .add, base, product, 64, address)
		}
		base
	}
	if m.address_width == 32 || m.base.width() == 32 || m.index.width() == 32 {
		truncated := fit(mut f, block, result, 32, false, address)
		result = fit(mut f, block, truncated, 64, false, address)
	}
	if m.segment in [.fs, .gs] && !m.address_only {
		segment := read_root(mut f, block, if m.segment == .fs { 56 } else { 57 }, 64, address)
		result = binary(mut f, block, .add, result, segment, 64, address)
	}
	return result
}

fn read_operand(mut f ir.Function, block int, operand &x86.Operand, bits int, address u64) int {
	return match operand.kind {
		.reg {
			fit(mut f, block, read_register(mut f, block, operand.reg, address), bits, false, address)
		}
		.imm { constant(mut f, block, operand.immediate, bits, address) }
		.memory {
			pointer := memory_address(mut f, block, operand, address)
			if operand.mem.address_only {
				fit(mut f, block, pointer, bits, false, address)
			} else {
				unary(mut f, block, .load, pointer, bits, address)
			}
		}
		else { f.append(block, ir.Inst{ op: .undef, bits: bits, address: address }) }
	}
}

fn write_operand(mut f ir.Function, block int, operand &x86.Operand, value int, address u64) {
	bits := operand.width
	if operand.kind == .memory {
		pointer := memory_address(mut f, block, operand, address)
		binary(mut f, block, .store, pointer, fit(mut f, block, value, bits, false, address), bits, address)
	} else if operand.kind == .reg {
		reg := operand.reg
		root := reg.root()
		if root < 0 { return }
		mut result := fit(mut f, block, value, bits, false, address)
		if bits == 32 {
			result = fit(mut f, block, result, 64, false, address)
		} else if bits < 64 {
			old := read_root(mut f, block, root, 64, address)
			result = f.append(block, ir.Inst{ op: .insert, bits: 64, a: old, b: result, imm: u64(reg.low_bit()), address: address })
		}
		set_root(mut f, block, root, result, 64, address)
	}
}

fn common_flags(mut f ir.Function, block int, result int, bits int, address u64) {
	zero := constant(mut f, block, 0, bits, address)
	set_root(mut f, block, 19, binary(mut f, block, .eq, result, zero, 1, address), 1, address)
	sign := f.append(block, ir.Inst{ op: .extract, a: result, bits: 1, imm: u64(bits - 1), address: address })
	set_root(mut f, block, 20, sign, 1, address)
	set_root(mut f, block, 17, unary(mut f, block, .parity, result, 1, address), 1, address)
}

fn arithmetic_flags(mut f ir.Function, block int, a int, b int, carry int, result int, subtract bool, preserve_carry bool, bits int, address u64) {
	common_flags(mut f, block, result, bits, address)
	if !preserve_carry {
		cf := f.append(block, ir.Inst{ op: if subtract { ir.Op.sub_borrow } else { ir.Op.add_carry }, bits: 1, a: a, b: b, c: carry, address: address })
		set_root(mut f, block, 16, cf, 1, address)
	}
	of := f.append(block, ir.Inst{
		op:      if subtract {
			ir.Op.sub_overflow
		} else {
			ir.Op.add_overflow
		}
		bits:    1
		a:       a
		b:       b
		c:       carry
		address: address
	})
	set_root(mut f, block, 21, of, 1, address)
	x := binary(mut f, block, .bxor, a, b, bits, address)
	y := binary(mut f, block, .bxor, x, result, bits, address)
	af := f.append(block, ir.Inst{ op: .extract, bits: 1, a: y, imm: 4, address: address })
	set_root(mut f, block, 18, af, 1, address)
}

fn undefined_flag(mut f ir.Function, block int, flag int, address u64) {
	value := f.append(block, ir.Inst{ op: .undef, bits: 1, address: address })
	set_root(mut f, block, flag, value, 1, address)
}

fn condition(mut f ir.Function, block int, mnemonic &string, address u64) int {
	suffix := if mnemonic.starts_with('cmov') {
		mnemonic[4..]
	} else if mnemonic.starts_with('set') {
		mnemonic[3..]
	} else if mnemonic.starts_with('j') {
		mnemonic[1..]
	} else {
		mnemonic.clone()
	}
	if suffix in ['rcxz', 'ecxz', 'cxz'] {
		reg := if suffix == 'rcxz' {
			x86.Register.rcx
		} else if suffix == 'ecxz' {
			x86.Register.ecx
		} else {
			x86.Register.cx
		}
		a := read_register(mut f, block, reg, address)
		zero := constant(mut f, block, 0, reg.width(), address)
		return binary(mut f, block, .eq, a, zero, 1, address)
	}
	cf := read_root(mut f, block, 16, 1, address)
	zf := read_root(mut f, block, 19, 1, address)
	sf := read_root(mut f, block, 20, 1, address)
	of := read_root(mut f, block, 21, 1, address)
	pf := read_root(mut f, block, 17, 1, address)
	return match suffix {
		'e', 'z' { zf }
		'ne', 'nz' { unary(mut f, block, .bit_not, zf, 1, address) }
		'b', 'c', 'nae' { cf }
		'ae', 'nb', 'nc' { unary(mut f, block, .bit_not, cf, 1, address) }
		'be', 'na' { binary(mut f, block, .bor, cf, zf, 1, address) }
		'a', 'nbe' {
			unary(mut f, block, .bit_not, binary(mut f, block, .bor, cf, zf, 1, address), 1, address)
		}
		'l', 'nge' { binary(mut f, block, .bxor, sf, of, 1, address) }
		'ge', 'nl' {
			unary(mut f, block, .bit_not, binary(mut f, block, .bxor, sf, of, 1, address), 1, address)
		}
		'le', 'ng' {
			binary(mut f, block, .bor, zf, binary(mut f, block, .bxor, sf, of, 1, address), 1, address)
		}
		'g', 'nle' {
			unary(mut f, block, .bit_not, binary(mut f, block, .bor, zf, binary(mut f, block, .bxor, sf, of, 1, address), 1, address), 1, address)
		}
		's' { sf }
		'ns' { unary(mut f, block, .bit_not, sf, 1, address) }
		'o' { of }
		'no' { unary(mut f, block, .bit_not, of, 1, address) }
		'p', 'pe' { pf }
		'np', 'po' { unary(mut f, block, .bit_not, pf, 1, address) }
		else { f.append(block, ir.Inst{ op: .undef, bits: 1, address: address }) }
	}
}

fn lift_instruction(mut f ir.Function, block int, ins &x86.Instruction) bool {
	address := ins.address
	mnemonic := &ins.mnemonic
	if *mnemonic in ['nop', 'endbr64', 'endbr32'] { return true }
	if *mnemonic in ['cld', 'std', 'clc', 'stc'] {
		reg := if *mnemonic in ['cld', 'std'] { 22 } else { 16 }
		set_root(mut f, block, reg, constant(mut f, block, if *mnemonic in ['std', 'stc'] {
			1
		} else {
			0
		}, 1, address), 1, address)
		return true
	}
	if *mnemonic == 'cmc' {
		old := read_root(mut f, block, 16, 1, address)
		set_root(mut f, block, 16, unary(mut f, block, .bit_not, old, 1, address), 1, address)
		return true
	}
	if lift_scalar_extra(mut f, block, ins) { return true }
	if ins.rep || ins.repne { return false }
	// Like the upstream machine model, the IR describes one sequential execution.
	// LOCK changes atomicity, not these read/modify/write values or flags.
	if ins.locked && (*mnemonic !in ['add', 'adc', 'sub', 'sbb', 'and', 'or', 'xor', 'inc', 'dec',
		'not', 'neg', 'xchg', 'xadd', 'cmpxchg', 'bts', 'btr', 'btc']
		|| ins.visible_count == 0 || ins.operands[0].kind != .memory) {
		return false
	}
	if lift_extended(mut f, block, ins) { return true }
	if lift_vector(mut f, block, ins) { return true }
	for op in ins.operands {
		if op.visible && (op.width > 64 || (op.kind == .reg && !op.reg.is_gpr())) { return false }
	}
	if *mnemonic in ['push', 'pop', 'leave'] { return lift_stack(mut f, block, ins) }
	if *mnemonic in ['cdqe', 'cwde', 'cbw', 'cdq', 'cqo', 'cwd'] {
		input_reg := match *mnemonic {
			'cbw' { x86.Register.al }
			'cwde', 'cwd' { x86.Register.ax }
			'cdqe', 'cdq' { x86.Register.eax }
			else { x86.Register.rax }
		}
		output_reg := match *mnemonic {
			'cbw' { x86.Register.ax }
			'cwde' { x86.Register.eax }
			'cdqe' { x86.Register.rax }
			'cwd' { x86.Register.dx }
			'cdq' { x86.Register.edx }
			else { x86.Register.rdx }
		}
		a := read_register(mut f, block, input_reg, address)
		mut result := fit(mut f, block, a, output_reg.width(), true, address)
		if *mnemonic in ['cwd', 'cdq', 'cqo'] {
			shift := constant(mut f, block, u64(input_reg.width() - 1), input_reg.width(), address)
			result = binary(mut f, block, .ashr, a, shift, input_reg.width(), address)
		}
		write_operand(mut f, block, &x86.Operand{ kind: .reg, reg: output_reg, width: output_reg.width() }, result, address)
		return true
	}
	if ins.visible_count == 0 { return false }
	dst := &ins.operands[0]
	bits := dst.width
	if bits < 1 || bits > 64 { return false }
	if *mnemonic in ['mov', 'movzx', 'movsx', 'movsxd', 'lea'] && ins.visible_count == 2 {
		src := &ins.operands[1]
		value := if *mnemonic == 'lea' {
			memory_address(mut f, block, src, address)
		} else {
			read_operand(mut f, block, src, if *mnemonic == 'mov' { bits } else { src.width }, address)
		}
		write_operand(mut f, block, dst, fit(mut f, block, value, bits, *mnemonic in [
			'movsx',
			'movsxd',
		], address), address)
		return true
	}
	if mnemonic.starts_with('cmov') && ins.visible_count == 2 {
		old := read_operand(mut f, block, dst, bits, address)
		value := read_operand(mut f, block, &ins.operands[1], bits, address)
		cond := condition(mut f, block, mnemonic, address)
		write_operand(mut f, block, dst, select_value(mut f, block, cond, value, old, bits, address), address)
		return true
	}
	if mnemonic.starts_with('set') && ins.visible_count == 1 {
		cond := condition(mut f, block, mnemonic, address)
		write_operand(mut f, block, dst, fit(mut f, block, cond, bits, false, address), address)
		return true
	}
	if *mnemonic in ['add', 'sub', 'adc', 'sbb', 'cmp', 'and', 'or', 'xor', 'test'] && ins.visible_count == 2 {
		a := read_operand(mut f, block, dst, bits, address)
		b := read_operand(mut f, block, &ins.operands[1], bits, address)
		op := match *mnemonic {
			'add', 'adc' { ir.Op.add }
			'sub', 'sbb', 'cmp' { ir.Op.sub }
			'and', 'test' { ir.Op.band }
			'or' { ir.Op.bor }
			else { ir.Op.bxor }
		}
		mut value := binary(mut f, block, op, a, b, bits, address)
		carry := if *mnemonic in ['adc', 'sbb'] {
			read_root(mut f, block, 16, 1, address)
		} else {
			constant(mut f, block, 0, 1, address)
		}
		if *mnemonic in ['adc', 'sbb'] {
			c := fit(mut f, block, carry, bits, false, address)
			value = binary(mut f, block, op, value, c, bits, address)
		}
		if *mnemonic in ['and', 'or', 'xor', 'test'] {
			common_flags(mut f, block, value, bits, address)
			zero := constant(mut f, block, 0, 1, address)
			set_root(mut f, block, 16, zero, 1, address)
			set_root(mut f, block, 21, zero, 1, address)
			undefined_flag(mut f, block, 18, address)
		} else {
			arithmetic_flags(mut f, block, a, b, carry, value, *mnemonic in ['sub', 'sbb', 'cmp'], false, bits, address)
		}
		if *mnemonic !in ['cmp', 'test'] { write_operand(mut f, block, dst, value, address) }
		return true
	}
	if *mnemonic in ['inc', 'dec', 'neg', 'not', 'bswap'] && ins.visible_count == 1 {
		if *mnemonic == 'bswap' && bits !in [32, 64] { return false }
		a := read_operand(mut f, block, dst, bits, address)
		if *mnemonic in ['not', 'bswap'] {
			write_operand(mut f, block, dst, unary(mut f, block, if *mnemonic == 'not' {
				ir.Op.bit_not
			} else {
				ir.Op.bswap
			}, a, bits, address), address)
			return true
		}
		one := constant(mut f, block, 1, bits, address)
		zero := constant(mut f, block, 0, bits, address)
		carry := constant(mut f, block, 0, 1, address)
		left := if *mnemonic == 'neg' { zero } else { a }
		right := if *mnemonic == 'neg' { a } else { one }
		value := binary(mut f, block, if *mnemonic == 'inc' { ir.Op.add } else { ir.Op.sub }, left, right, bits, address)
		arithmetic_flags(mut f, block, left, right, carry, value, *mnemonic != 'inc', *mnemonic != 'neg', bits, address)
		write_operand(mut f, block, dst, value, address)
		return true
	}
	if *mnemonic == 'xchg' && ins.visible_count == 2 && dst.kind == .reg && ins.operands[1].kind == .reg {
		a := read_operand(mut f, block, dst, bits, address)
		b := read_operand(mut f, block, &ins.operands[1], bits, address)
		write_operand(mut f, block, dst, b, address)
		write_operand(mut f, block, &ins.operands[1], a, address)
		return true
	}
	if *mnemonic in ['imul', 'mul'] { return lift_multiply(mut f, block, ins) }
	if *mnemonic in ['shl', 'sal', 'shr', 'sar', 'rol', 'ror'] {
		return lift_shift(mut f, block, ins)
	}
	if *mnemonic in ['bsf', 'bsr', 'tzcnt', 'lzcnt', 'popcnt'] && ins.visible_count == 2 {
		return lift_bitcount(mut f, block, ins)
	}
	return false
}

// Match fd-x86::cx::writes_whole_root. A partial opaque write depends on the
// preserved part of its root, including XMM writes and sub-32-bit GPR writes.
fn unknown_writes_whole_root(reg x86.Register) bool {
	r := int(reg)
	return (reg.is_gpr() && reg.width() in [32, 64])
		|| (r >= int(x86.Register.ymm0) && r <= int(x86.Register.ymm31))
		|| (r >= int(x86.Register.zmm0) && r <= int(x86.Register.zmm31))
		|| (r >= int(x86.Register.mm0) && r <= int(x86.Register.mm7))
		|| (r >= int(x86.Register.k0) && r <= int(x86.Register.k7))
}

fn unknown_saved_state() x86.RegSet {
	mut state := x86.RegSet{}
	for root in x86.root_xmm0 .. x86.root_mxcsr + 1 { state.insert(root) }
	for root in x86.root_fpr0 .. x86.root_avx512 + 1 { state.insert(root) }
	return state
}

fn unknown(mut f ir.Function, block int, ins &x86.Instruction) {
	mut reads := ins.read_regs
	mut writes := ins.write_regs
	// fd-x86 bounds every opaque memory write as a read/write effect.
	mut reads_memory := ins.reads_memory || ins.writes_memory
	mut writes_memory := ins.writes_memory
	for operand in ins.operands {
		if operand.kind == .reg && operand.write && !unknown_writes_whole_root(operand.reg) {
			reads.add_register(operand.reg)
		}
	}
	// Decoder operand lists omit these implicit machine-state effects. Keep
	// the same conservative supplements as fd-x86::cx::special_state.
	match ins.mnemonic {
		'syscall', 'sysenter', 'int', 'int1', 'into' {
			for root in [x86.root_rax, x86.root_rdi, x86.root_rsi, x86.root_rdx, 10, 8, 9,
				x86.root_rsp] {
				reads.insert(root)
			}
			for root in [x86.root_rax, x86.root_rcx, 11] { writes.insert(root) }
			reads_memory = true
			writes_memory = true
		}
		'fxsave', 'fxsave64', 'xsave', 'xsave64', 'xsavec', 'xsavec64', 'xsaveopt', 'xsaveopt64',
		'xsaves', 'xsaves64' {
			reads = reads.union(unknown_saved_state())
			reads_memory = true
			writes_memory = true
		}
		'fxrstor', 'fxrstor64', 'xrstor', 'xrstor64', 'xrstors', 'xrstors64' {
			writes = writes.union(unknown_saved_state())
			reads_memory = true
		}
		'ldmxcsr', 'vldmxcsr' {
			writes.insert(x86.root_mxcsr)
			reads_memory = true
		}
		'emms', 'femms' {
			writes.insert(x86.root_fpsw)
			writes.insert(x86.root_fptw)
		}
		else {
			if ins.x87 {
				// The stack top is not tracked, so an opaque x87 operation may
				// touch every physical data register and control/status/tag word.
				for root in x86.root_fpr0 .. x86.root_fptw + 1 {
					reads.insert(root)
					writes.insert(root)
				}
			} else {
				for operand in ins.operands {
					if operand.kind == .reg && operand.visible && int(operand.reg) >= int(x86.Register.mm0) && int(operand.reg) <= int(x86.Register.mm7) {
						writes.insert(x86.root_fpsw)
						writes.insert(x86.root_fptw)
						break
					}
				}
			}
		}
	}
	site := f.add_effect(ir.EffectSite{ name: 'unlifted ${ins.text}', reads: expand_vector_roots(reads.roots()), writes: expand_vector_roots(writes.roots()), reads_memory: reads_memory, writes_memory: writes_memory })
	f.append(block, ir.Inst{ op: .unknown, bits: 0, imm: u64(site), address: ins.address })
}

fn callee_name(program &discover.Program, img &image.Image, target u64, slot u64) string {
	if index := program.function_at(target) {
		f := &program.functions[index]
		return if f.c_name.len > 0 { f.c_name.clone() } else { discover.identifier(&f.name) }
	}
	if index := img.import_index(target, slot) {
		return discover.identifier(&img.imports[index].name)
	}
	return if target == 0 { '' } else { 'sub_${target:x}' }
}

fn call_arguments(mut f ir.Function, block int, address u64, abi ir.Abi) []int {
	mut args := []int{}
	for reg in ir.candidate_argument_registers(abi) {
		args << read_root(mut f, block, reg, 64, address)
	}
	return args
}

fn lift_call(mut f ir.Function, block int, img &image.Image, program &discover.Program, ins &x86.Instruction, target u64, tail bool, asserted_target bool) {
	slot := if asserted_target { u64(0) } else { ins.constant_memory_address() or { u64(0) } }
	name := callee_name(program, img, target, slot)
	indirect := if !ins.has_target && target == 0 && name.len == 0 && ins.visible_count > 0 {
		read_operand(mut f, block, &ins.operands[0], 64, ins.address)
	} else {
		-1
	}
	abi := image_call_abi(img)
	args := call_arguments(mut f, block, ins.address, abi)
	site := f.add_call(ir.CallSite{ name: name, target: target, slot: slot, indirect: indirect, args: args, arg_regs: ir.candidate_argument_registers(abi), writes: ir.caller_saved_registers(abi), likely: true, abi: abi, has_abi: true })
	if tail {
		f.set_term(block, ir.Term{ kind: .tail_call, value: indirect, target_address: target, site: site, address: ins.address })
		return
	}
	value := f.append(block, ir.Inst{ op: .call, bits: 64, imm: u64(site), address: ins.address })
	set_root(mut f, block, 0, value, 64, ins.address)
}
