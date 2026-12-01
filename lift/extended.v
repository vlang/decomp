// Copyright (c) 2026 Dimitri Fourny and contributors; V decomp contributors.
// SPDX-License-Identifier: MIT
// Integer instruction families with multi-register results or conditional writes.
module lift

import ir
import x86

fn lift_extended(mut f ir.Function, block int, ins &x86.Instruction) bool {
	// The source models sequential memory; LOCK preserves these value semantics.
	if ins.rep || ins.repne { return false }
	if ins.locked && (ins.mnemonic !in ['xadd', 'cmpxchg', 'bts', 'btr', 'btc']
		|| ins.visible_count == 0 || ins.operands[0].kind != .memory) {
		return false
	}
	match ins.mnemonic {
		'div', 'idiv' { return lift_divide(mut f, block, ins) }
		'bt', 'bts', 'btr', 'btc' { return lift_bit_test(mut f, block, ins) }
		'shld', 'shrd' { return lift_double_shift(mut f, block, ins) }
		'rcl', 'rcr' { return lift_carry_rotate(mut f, block, ins) }
		'adcx', 'adox' { return lift_independent_carry(mut f, block, ins) }
		'xadd' { return lift_xadd(mut f, block, ins) }
		'cmpxchg' { return lift_cmpxchg(mut f, block, ins) }
		'mulx' { return lift_mulx(mut f, block, ins) }
		'shlx', 'shrx', 'sarx' { return lift_bmi_shift(mut f, block, ins) }
		'andn' { return lift_andn(mut f, block, ins) }
		'blsi', 'blsmsk', 'blsr' { return lift_bmi_bit(mut f, block, ins) }
		'rorx' { return lift_rorx(mut f, block, ins) }
		else { return false }
	}
}

fn scalar_operands(ins &x86.Instruction, count int) bool {
	if ins.visible_count != count { return false }
	for op in ins.operands {
		if op.visible && (op.width > 64 || (op.kind == .reg && !op.reg.is_gpr())) {
			return false
		}
	}
	return true
}

fn accumulator(bits int) x86.Register {
	return match bits {
		8 { x86.Register.al }
		16 { x86.Register.ax }
		32 { x86.Register.eax }
		else { x86.Register.rax }
	}
}

fn upper_accumulator(bits int) x86.Register {
	return match bits {
		8 { x86.Register.ah }
		16 { x86.Register.dx }
		32 { x86.Register.edx }
		else { x86.Register.rdx }
	}
}

fn register_operand(reg x86.Register) x86.Operand {
	return x86.Operand{ kind: .reg, reg: reg, width: reg.width() }
}

fn lift_divide(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 1) { return false }
	bits := ins.operands[0].width
	if bits !in [8, 16, 32, 64] { return false }
	address := ins.address
	low_reg := accumulator(bits)
	high_reg := upper_accumulator(bits)
	low := read_register(mut f, block, low_reg, address)
	high := read_register(mut f, block, high_reg, address)
	divisor := read_operand(mut f, block, &ins.operands[0], bits, address)
	signed := ins.mnemonic == 'idiv'
	quotient := f.append(block, ir.Inst{ op: if signed { ir.Op.sdiv_wide } else { ir.Op.udiv_wide }, bits: bits, a: high, b: low, c: divisor, address: address })
	remainder := f.append(block, ir.Inst{ op: if signed { ir.Op.srem_wide } else { ir.Op.urem_wide }, bits: bits, a: high, b: low, c: divisor, address: address })
	low_operand := register_operand(low_reg)
	high_operand := register_operand(high_reg)
	write_operand(mut f, block, &low_operand, quotient, address)
	write_operand(mut f, block, &high_operand, remainder, address)
	for flag in [16, 17, 18, 19, 20, 21] { undefined_flag(mut f, block, flag, address) }
	return true
}

// Keep a memory operand's effective address across writes to address registers.
fn extended_store(mut f ir.Function, block int, destination &x86.Operand, pointer int, value int, address u64) {
	if destination.kind == .memory {
		binary(mut f, block, .store, pointer, fit(mut f, block, value, destination.width, false, address), destination.width, address)
	} else {
		write_operand(mut f, block, destination, value, address)
	}
}

fn lift_bit_test(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 2) { return false }
	dst := &ins.operands[0]
	src := &ins.operands[1]
	bits := dst.width
	if bits !in [16, 32, 64] { return false }
	// Address-size overrides combine a wrapped offset with segment bases. Keep
	// that uncommon memory form explicit until the address IR has a separate offset.
	if dst.kind == .memory && ins.address_width != 64 { return false }
	address := ins.address
	index := read_operand(mut f, block, src, bits, address)
	index_mask := constant(mut f, block, u64(bits - 1), bits, address)
	bit_index := binary(mut f, block, .band, index, index_mask, bits, address)
	mut pointer := -1
	mut value := -1
	if dst.kind == .memory {
		pointer = memory_address(mut f, block, dst, address)
		if src.kind == .reg {
			wide_index := fit(mut f, block, index, 64, true, address)
			count := constant(mut f, block, match bits {
				16 { u64(4) }
				32 { u64(5) }
				else { u64(6) }
			}, 64, address)
			word := binary(mut f, block, .ashr, wide_index, count, 64, address)
			word_size := constant(mut f, block, u64(bits / 8), 64, address)
			offset := binary(mut f, block, .mul, word, word_size, 64, address)
			pointer = binary(mut f, block, .add, pointer, offset, 64, address)
		}
		value = unary(mut f, block, .load, pointer, bits, address)
	} else {
		value = read_operand(mut f, block, dst, bits, address)
	}
	shifted := binary(mut f, block, .lshr, value, bit_index, bits, address)
	carry := fit(mut f, block, shifted, 1, false, address)
	set_root(mut f, block, 16, carry, 1, address)
	for flag in [17, 18, 20, 21] { undefined_flag(mut f, block, flag, address) }
	if ins.mnemonic != 'bt' {
		one := constant(mut f, block, 1, bits, address)
		bit := binary(mut f, block, .shl, one, bit_index, bits, address)
		result := match ins.mnemonic {
			'bts' { binary(mut f, block, .bor, value, bit, bits, address) }
			'btr' {
				binary(mut f, block, .band, value, unary(mut f, block, .bit_not, bit, bits, address), bits, address)
			}
			else { binary(mut f, block, .bxor, value, bit, bits, address) }
		}
		extended_store(mut f, block, dst, pointer, result, address)
	}
	return true
}

fn lift_independent_carry(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 2) { return false }
	dst := &ins.operands[0]
	bits := dst.width
	if bits !in [32, 64] || dst.kind != .reg { return false }
	address := ins.address
	a := read_operand(mut f, block, dst, bits, address)
	b := read_operand(mut f, block, &ins.operands[1], bits, address)
	flag := if ins.mnemonic == 'adcx' { 16 } else { 21 }
	carry := read_root(mut f, block, flag, 1, address)
	partial := binary(mut f, block, .add, a, b, bits, address)
	result := binary(mut f, block, .add, partial, fit(mut f, block, carry, bits, false, address), bits, address)
	new_carry := f.append(block, ir.Inst{ op: .add_carry, bits: 1, a: a, b: b, c: carry, address: address })
	write_operand(mut f, block, dst, result, address)
	set_root(mut f, block, flag, new_carry, 1, address)
	return true
}

fn lift_xadd(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 2) { return false }
	dst := &ins.operands[0]
	src := &ins.operands[1]
	bits := dst.width
	if bits !in [8, 16, 32, 64] || src.kind != .reg { return false }
	address := ins.address
	pointer := if dst.kind == .memory { memory_address(mut f, block, dst, address) } else { -1 }
	a := read_operand(mut f, block, dst, bits, address)
	b := read_operand(mut f, block, src, bits, address)
	result := binary(mut f, block, .add, a, b, bits, address)
	zero := constant(mut f, block, 0, 1, address)
	arithmetic_flags(mut f, block, a, b, zero, result, false, false, bits, address)
	// xadd eax,eax leaves the sum, so source assignment precedes destination.
	write_operand(mut f, block, src, a, address)
	extended_store(mut f, block, dst, pointer, result, address)
	return true
}

fn merged_register_value(mut f ir.Function, block int, old int, reg x86.Register, value int, address u64) int {
	bits := reg.width()
	part := fit(mut f, block, value, bits, false, address)
	if bits == 64 { return part }
	if bits == 32 { return fit(mut f, block, part, 64, false, address) }
	return f.append(block, ir.Inst{ op: .insert, bits: 64, a: old, b: part, imm: u64(reg.low_bit()), address: address })
}

fn lift_cmpxchg(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 2) { return false }
	dst := &ins.operands[0]
	src := &ins.operands[1]
	bits := dst.width
	if bits !in [8, 16, 32, 64] || src.kind != .reg { return false }
	address := ins.address
	acc := accumulator(bits)
	old_acc := read_root(mut f, block, 0, 64, address)
	a := read_register(mut f, block, acc, address)
	b := read_operand(mut f, block, dst, bits, address)
	new_value := read_operand(mut f, block, src, bits, address)
	pointer := if dst.kind == .memory { memory_address(mut f, block, dst, address) } else { -1 }
	old_destination := if dst.kind == .reg {
		read_root(mut f, block, dst.reg.root(), 64, address)
	} else {
		-1
	}
	difference := binary(mut f, block, .sub, a, b, bits, address)
	zero := constant(mut f, block, 0, 1, address)
	arithmetic_flags(mut f, block, a, b, zero, difference, true, false, bits, address)
	equal := binary(mut f, block, .eq, a, b, 1, address)
	failure_acc := merged_register_value(mut f, block, old_acc, acc, b, address)
	if dst.kind == .reg && dst.reg.root() == 0 {
		// AL and AH can be different operands in the same physical root.
		success := merged_register_value(mut f, block, old_acc, dst.reg, new_value, address)
		set_root(mut f, block, 0, select_value(mut f, block, equal, success, failure_acc, 64, address), 64, address)
	} else {
		set_root(mut f, block, 0, select_value(mut f, block, equal, old_acc, failure_acc, 64, address), 64, address)
		if dst.kind == .reg {
			success := merged_register_value(mut f, block, old_destination, dst.reg, new_value, address)
			set_root(mut f, block, dst.reg.root(), select_value(mut f, block, equal, success, old_destination, 64, address), 64, address)
		} else {
			// x86 issues a memory write even when comparison fails (the old value).
			result := select_value(mut f, block, equal, new_value, b, bits, address)
			extended_store(mut f, block, dst, pointer, result, address)
		}
	}
	return true
}

fn lift_double_shift(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 3) { return false }
	dst := &ins.operands[0]
	bits := dst.width
	if bits !in [16, 32, 64] { return false }
	address := ins.address
	a := read_operand(mut f, block, dst, bits, address)
	b := read_operand(mut f, block, &ins.operands[1], bits, address)
	if zero_immediate_shift(mut f, block, ins, 2, a) { return true }
	raw := read_operand(mut f, block, &ins.operands[2], bits, address)
	mask := constant(mut f, block, if bits == 64 { u64(63) } else { u64(31) }, bits, address)
	count := binary(mut f, block, .band, raw, mask, bits, address)
	width := constant(mut f, block, u64(bits), bits, address)
	zero := constant(mut f, block, 0, bits, address)
	one := constant(mut f, block, 1, bits, address)
	active := binary(mut f, block, .ne, count, zero, 1, address)
	single := binary(mut f, block, .eq, count, one, 1, address)
	valid := binary(mut f, block, .ule, count, width, 1, address)
	opposite := binary(mut f, block, .sub, width, count, bits, address)
	left := ins.mnemonic == 'shld'
	part1 := binary(mut f, block, if left { ir.Op.shl } else { ir.Op.lshr }, a, count, bits, address)
	part2 := binary(mut f, block, if left { ir.Op.lshr } else { ir.Op.shl }, b, opposite, bits, address)
	combined := binary(mut f, block, .bor, part1, part2, bits, address)
	undefined_result := f.append(block, ir.Inst{ op: .undef, bits: bits, address: address })
	result := select_value(mut f, block, valid, combined, undefined_result, bits, address)
	old_cf := read_root(mut f, block, 16, 1, address)
	old_of := read_root(mut f, block, 21, 1, address)
	carry_shift := if left {
		opposite
	} else {
		binary(mut f, block, .sub, count, one, bits, address)
	}
	shifted := binary(mut f, block, .lshr, a, carry_shift, bits, address)
	carry := fit(mut f, block, shifted, 1, false, address)
	undefined_flag_value := f.append(block, ir.Inst{ op: .undef, bits: 1, address: address })
	new_cf := select_value(mut f, block, valid, carry, undefined_flag_value, 1, address)
	set_root(mut f, block, 16, select_value(mut f, block, active, new_cf, old_cf, 1, address), 1, address)
	old_msb := f.append(block, ir.Inst{ op: .extract, bits: 1, a: a, imm: u64(bits - 1), address: address })
	msb := f.append(block, ir.Inst{ op: .extract, bits: 1, a: result, imm: u64(bits - 1), address: address })
	of := binary(mut f, block, .bxor, old_msb, msb, 1, address)
	new_of := select_value(mut f, block, single, of, undefined_flag_value, 1, address)
	set_root(mut f, block, 21, select_value(mut f, block, active, new_of, old_of, 1, address), 1, address)
	for flag in [17, 18, 19, 20] {
		old := read_root(mut f, block, flag, 1, address)
		new := match flag {
			17 { unary(mut f, block, .parity, result, 1, address) }
			19 { binary(mut f, block, .eq, result, zero, 1, address) }
			20 { msb }
			else { undefined_flag_value }
		}
		set_root(mut f, block, flag, select_value(mut f, block, active, new, old, 1, address), 1, address)
	}
	write_operand(mut f, block, dst, result, address)
	return true
}

fn lift_carry_rotate(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 2) { return false }
	dst := &ins.operands[0]
	bits := dst.width
	if bits !in [8, 16, 32, 64] { return false }
	address := ins.address
	a := read_operand(mut f, block, dst, bits, address)
	if zero_immediate_shift(mut f, block, ins, 1, a) { return true }
	raw := read_operand(mut f, block, &ins.operands[1], bits, address)
	mask := constant(mut f, block, if bits == 64 { u64(63) } else { u64(31) }, bits, address)
	masked_count := binary(mut f, block, .band, raw, mask, bits, address)
	mut count := masked_count
	if bits < 32 {
		divisor := constant(mut f, block, u64(bits + 1), bits, address)
		count = binary(mut f, block, .urem, count, divisor, bits, address)
	}
	zero := constant(mut f, block, 0, bits, address)
	one := constant(mut f, block, 1, bits, address)
	active := binary(mut f, block, .ne, masked_count, zero, 1, address)
	single := binary(mut f, block, .eq, masked_count, one, 1, address)
	old_cf := read_root(mut f, block, 16, 1, address)
	old_of := read_root(mut f, block, 21, 1, address)
	left := ins.mnemonic == 'rcl'
	mut rotated := -1
	mut new_cf := -1
	if bits < 64 {
		combined := binary(mut f, block, .concat, a, old_cf, bits + 1, address)
		combined_result := binary(mut f, block, if left { ir.Op.rol } else { ir.Op.ror }, combined, count, bits + 1, address)
		rotated = f.append(block, ir.Inst{ op: .extract, bits: bits, a: combined_result, imm: 1, address: address })
		new_cf = fit(mut f, block, combined_result, 1, false, address)
	} else {
		width := constant(mut f, block, 64, 64, address)
		wide_width := constant(mut f, block, 65, 64, address)
		before := binary(mut f, block, .sub, count, one, 64, address)
		opposite := binary(mut f, block, .sub, width, count, 64, address)
		wrap := binary(mut f, block, .sub, wide_width, count, 64, address)
		main := binary(mut f, block, if left { ir.Op.shl } else { ir.Op.lshr }, a, count, 64, address)
		tail := binary(mut f, block, if left { ir.Op.lshr } else { ir.Op.shl }, a, wrap, 64, address)
		carry_word := fit(mut f, block, old_cf, 64, false, address)
		carry_part := binary(mut f, block, .shl, carry_word, if left { before } else { opposite }, 64, address)
		partial := binary(mut f, block, .bor, main, tail, 64, address)
		rotated = binary(mut f, block, .bor, partial, carry_part, 64, address)
		shifted := binary(mut f, block, .lshr, a, if left { opposite } else { before }, 64, address)
		new_cf = fit(mut f, block, shifted, 1, false, address)
	}
	result := select_value(mut f, block, active, rotated, a, bits, address)
	carry := select_value(mut f, block, active, new_cf, old_cf, 1, address)
	set_root(mut f, block, 16, carry, 1, address)
	msb := f.append(block, ir.Inst{ op: .extract, bits: 1, a: if left { result } else { a }, imm: u64(bits - 1), address: address })
	of := binary(mut f, block, .bxor, msb, if left { carry } else { old_cf }, 1, address)
	undefined_value := f.append(block, ir.Inst{ op: .undef, bits: 1, address: address })
	new_of := select_value(mut f, block, single, of, undefined_value, 1, address)
	set_root(mut f, block, 21, select_value(mut f, block, active, new_of, old_of, 1, address), 1, address)
	write_operand(mut f, block, dst, result, address)
	return true
}

fn lift_mulx(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 3) { return false }
	bits := ins.operands[0].width
	if bits !in [32, 64] { return false }
	address := ins.address
	source := read_operand(mut f, block, &ins.operands[2], bits, address)
	implicit := read_register(mut f, block, if bits == 64 {
		x86.Register.rdx
	} else {
		x86.Register.edx
	}, address)
	low := binary(mut f, block, .mul, implicit, source, bits, address)
	high := binary(mut f, block, .mul_hi_u, implicit, source, bits, address)
	// Intel order: the first destination receives the high half, and wins if
	// both destinations name the same register.
	write_operand(mut f, block, &ins.operands[1], low, address)
	write_operand(mut f, block, &ins.operands[0], high, address)
	return true
}

fn lift_bmi_shift(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 3) { return false }
	bits := ins.operands[0].width
	if bits !in [32, 64] { return false }
	address := ins.address
	a := read_operand(mut f, block, &ins.operands[1], bits, address)
	raw := read_operand(mut f, block, &ins.operands[2], bits, address)
	mask := constant(mut f, block, u64(bits - 1), bits, address)
	count := binary(mut f, block, .band, raw, mask, bits, address)
	op := match ins.mnemonic {
		'shlx' { ir.Op.shl }
		'shrx' { ir.Op.lshr }
		else { ir.Op.ashr }
	}
	result := binary(mut f, block, op, a, count, bits, address)
	write_operand(mut f, block, &ins.operands[0], result, address)
	return true
}

fn lift_rorx(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 3) { return false }
	bits := ins.operands[0].width
	if bits !in [32, 64] { return false }
	a := read_operand(mut f, block, &ins.operands[1], bits, ins.address)
	count := read_operand(mut f, block, &ins.operands[2], bits, ins.address)
	result := binary(mut f, block, .ror, a, count, bits, ins.address)
	write_operand(mut f, block, &ins.operands[0], result, ins.address)
	return true
}

fn lift_andn(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 3) { return false }
	bits := ins.operands[0].width
	if bits !in [32, 64] { return false }
	address := ins.address
	a := read_operand(mut f, block, &ins.operands[1], bits, address)
	b := read_operand(mut f, block, &ins.operands[2], bits, address)
	result := binary(mut f, block, .band, unary(mut f, block, .bit_not, a, bits, address), b, bits, address)
	zero := constant(mut f, block, 0, bits, address)
	set_root(mut f, block, 19, binary(mut f, block, .eq, result, zero, 1, address), 1, address)
	set_root(mut f, block, 20, f.append(block, ir.Inst{ op: .extract, bits: 1, a: result, imm: u64(bits - 1), address: address }), 1, address)
	for flag in [16, 21] {
		set_root(mut f, block, flag, constant(mut f, block, 0, 1, address), 1, address)
	}
	for flag in [17, 18] { undefined_flag(mut f, block, flag, address) }
	write_operand(mut f, block, &ins.operands[0], result, address)
	return true
}

fn lift_bmi_bit(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !scalar_operands(ins, 2) { return false }
	bits := ins.operands[0].width
	if bits !in [32, 64] { return false }
	address := ins.address
	a := read_operand(mut f, block, &ins.operands[1], bits, address)
	one := constant(mut f, block, 1, bits, address)
	zero := constant(mut f, block, 0, bits, address)
	before := binary(mut f, block, .sub, a, one, bits, address)
	result := match ins.mnemonic {
		'blsi' {
			binary(mut f, block, .band, a, unary(mut f, block, .neg, a, bits, address), bits, address)
		}
		'blsmsk' { binary(mut f, block, .bxor, a, before, bits, address) }
		else { binary(mut f, block, .band, a, before, bits, address) }
	}
	cf := binary(mut f, block, if ins.mnemonic == 'blsi' { ir.Op.ne } else { ir.Op.eq }, a, zero, 1, address)
	set_root(mut f, block, 16, cf, 1, address)
	set_root(mut f, block, 21, constant(mut f, block, 0, 1, address), 1, address)
	set_root(mut f, block, 19, binary(mut f, block, .eq, result, zero, 1, address), 1, address)
	set_root(mut f, block, 20, f.append(block, ir.Inst{ op: .extract, bits: 1, a: result, imm: u64(bits - 1), address: address }), 1, address)
	for flag in [17, 18] { undefined_flag(mut f, block, flag, address) }
	write_operand(mut f, block, &ins.operands[0], result, address)
	return true
}
