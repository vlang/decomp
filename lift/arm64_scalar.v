// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn arm64_flags(mut f ir.Function, block int, a int, b int, carry int, result int, subtract bool, bits int, address u64) [4]int {
	n := f.append(block, ir.Inst{ op: .extract, bits: 1, a: result, imm: u64(bits - 1), address: address })
	z := binary(mut f, block, .eq, result, constant(mut f, block, 0, bits, address), 1, address)
	mut c := f.append(block, ir.Inst{ op: if subtract { ir.Op.sub_borrow } else { ir.Op.add_carry }, bits: 1, a: a, b: b, c: carry, address: address })
	if subtract { c = unary(mut f, block, .bit_not, c, 1, address) }
	v := f.append(block, ir.Inst{ op: if subtract { ir.Op.sub_overflow } else { ir.Op.add_overflow }, bits: 1, a: a, b: b, c: carry, address: address })
	return [n, z, c, v]!
}

fn arm64_set_flags(mut f ir.Function, block int, values [4]int, address u64) {
	for index, root in [x86.arm_n, x86.arm_z, x86.arm_c, x86.arm_v] {
		set_root(mut f, block, root, values[index], 1, address)
	}
}

fn lift_arm64_instruction(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !ins.is_arm64 || ins.arm_unknown { return false }
	name := &ins.mnemonic
	address := ins.address
	if *name in ['nop', 'bti'] { return true }
	if *name in ['dmb', 'dsb', 'isb', 'yield'] {
		mut args := []int{}
		for op in ins.operands {
			if op.kind == .imm { args << constant(mut f, block, op.immediate, 64, address) }
		}
		emit_intrinsic(mut f, block, 'arm64_${*name}', args, [], false, address)
		return true
	}
	if lift_arm64_pointer_authentication(mut f, block, ins) { return true }
	if arm64_system_register(mut f, block, ins) { return true }
	if lift_arm64_atomic(mut f, block, ins) { return true }
	if lift_arm64_memory(mut f, block, ins) { return true }
	if lift_arm64_float(mut f, block, ins) { return true }
	if lift_arm64_vector(mut f, block, ins) { return true }
	if ins.visible_count < 1 { return false }
	dst := &ins.operands[0]
	bits := dst.width
	if bits !in [32, 64] { return false }
	if *name in ['ccmp', 'ccmn'] && ins.visible_count == 3 {
		a := arm64_read_operand(mut f, block, dst, bits, address)
		b := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		cond := arm64_condition(mut f, block, ins.arm_condition, address)
		carry := constant(mut f, block, 0, 1, address)
		subtract := *name == 'ccmp'
		value := binary(mut f, block, if subtract { ir.Op.sub } else { ir.Op.add }, a, b, bits, address)
		flags := arm64_flags(mut f, block, a, b, carry, value, subtract, bits, address)
		mut chosen := [4]int{}
		for i in 0 .. 4 {
			fallback := constant(mut f, block, (ins.operands[2].immediate >> (3 - i)) & 1, 1, address)
			chosen[i] = select_value(mut f, block, cond, flags[i], fallback, 1, address)
		}
		arm64_set_flags(mut f, block, chosen, address)
		return true
	}
	if dst.kind != .reg || dst.reg.root() >= x86.arm_v0 { return false }
	if *name in ['adr', 'adrp', 'mov', 'movz', 'movn', 'movk'] && ins.visible_count == 2 {
		mut value := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		if *name == 'movn' { value = unary(mut f, block, .bit_not, value, bits, address) }
		if *name == 'movk' {
			old := arm64_read_register(mut f, block, dst.reg, address)
			low := constant(mut f, block, ins.operands[1].immediate, 16, address)
			value = f.append(block, ir.Inst{ op: .insert, bits: bits, a: old, b: low, imm: u64(ins.operands[1].shift), address: address })
		}
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	if *name in ['add', 'adds', 'sub', 'subs', 'adc', 'adcs', 'sbc', 'sbcs', 'and', 'ands', 'orr',
		'orn', 'eor', 'eon', 'bic', 'bics'] && ins.visible_count == 3 {
		a := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		mut b := arm64_read_operand(mut f, block, &ins.operands[2], bits, address)
		op := match *name {
			'add', 'adds', 'adc', 'adcs' { ir.Op.add }
			'sub', 'subs', 'sbc', 'sbcs' { ir.Op.sub }
			'and', 'ands', 'bic', 'bics' { ir.Op.band }
			'orr', 'orn' { ir.Op.bor }
			else { ir.Op.bxor }
		}
		if *name in ['orn', 'eon', 'bic', 'bics'] {
			b = unary(mut f, block, .bit_not, b, bits, address)
		}
		mut carry := constant(mut f, block, 0, 1, address)
		if *name in ['adc', 'adcs', 'sbc', 'sbcs'] {
			carry = read_root(mut f, block, x86.arm_c, 1, address)
			if *name in ['sbc', 'sbcs'] { carry = unary(mut f, block, .bit_not, carry, 1, address) }
		}
		mut value := binary(mut f, block, op, a, b, bits, address)
		if *name in ['adc', 'adcs', 'sbc', 'sbcs'] {
			value = binary(mut f, block, op, value, fit(mut f, block, carry, bits, false, address), bits, address)
		}
		if ins.sets_flags {
			if op in [.band, .bor, .bxor] {
				n := f.append(block, ir.Inst{ op: .extract, bits: 1, a: value, imm: u64(bits - 1), address: address })
				z := binary(mut f, block, .eq, value, constant(mut f, block, 0, bits, address), 1, address)
				zero := constant(mut f, block, 0, 1, address)
				arm64_set_flags(mut f, block, [n, z, zero, zero]!, address)
			} else {
				arm64_set_flags(mut f, block, arm64_flags(mut f, block, a, b, carry, value, op == .sub, bits, address), address)
			}
		}
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	if *name in ['csel', 'csinc', 'csinv', 'csneg'] && ins.visible_count == 3 {
		a := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		mut b := arm64_read_operand(mut f, block, &ins.operands[2], bits, address)
		if *name == 'csinc' {
			b = binary(mut f, block, .add, b, constant(mut f, block, 1, bits, address), bits, address)
		}
		if *name == 'csinv' { b = unary(mut f, block, .bit_not, b, bits, address) }
		if *name == 'csneg' { b = unary(mut f, block, .neg, b, bits, address) }
		cond := arm64_condition(mut f, block, ins.arm_condition, address)
		arm64_write_register(mut f, block, dst.reg, select_value(mut f, block, cond, a, b, bits, address), address)
		return true
	}
	if *name in ['madd', 'msub', 'smaddl', 'smsubl', 'umaddl', 'umsubl'] && ins.visible_count == 4 {
		long := *name in ['smaddl', 'smsubl', 'umaddl', 'umsubl']
		signed := *name in ['smaddl', 'smsubl']
		x := arm64_read_operand(mut f, block, &ins.operands[1], if long { 32 } else { bits }, address)
		y := arm64_read_operand(mut f, block, &ins.operands[2], if long { 32 } else { bits }, address)
		a := fit(mut f, block, x, bits, signed, address)
		b := fit(mut f, block, y, bits, signed, address)
		c := arm64_read_operand(mut f, block, &ins.operands[3], bits, address)
		product := binary(mut f, block, .mul, a, b, bits, address)
		value := binary(mut f, block, if *name in ['msub', 'smsubl', 'umsubl'] {
			ir.Op.sub
		} else {
			ir.Op.add
		}, c, product, bits, address)
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	if *name in ['mul', 'smulh', 'umulh', 'sdiv', 'udiv', 'lslv', 'lsrv', 'asrv', 'rorv'] && ins.visible_count == 3 {
		a := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		mut b := arm64_read_operand(mut f, block, &ins.operands[2], bits, address)
		mut value := -1
		if *name in ['sdiv', 'udiv'] {
			value = arm64_divide(mut f, block, a, b, bits, *name == 'sdiv', address)
		} else {
			op := match *name {
				'mul' { ir.Op.mul }
				'smulh' { ir.Op.mul_hi_s }
				'umulh' { ir.Op.mul_hi_u }
				'lslv' { ir.Op.shl }
				'lsrv' { ir.Op.lshr }
				'asrv' { ir.Op.ashr }
				else { ir.Op.ror }
			}
			if *name in ['lslv', 'lsrv', 'asrv', 'rorv'] {
				b = binary(mut f, block, .band, b, constant(mut f, block, u64(bits - 1), bits, address), bits, address)
			}
			value = binary(mut f, block, op, a, b, bits, address)
		}
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	if *name in ['ubfm', 'sbfm', 'bfm'] && ins.visible_count == 4 {
		return arm64_bitfield(mut f, block, ins)
	}
	if *name == 'extr' && ins.visible_count == 4 {
		n := int(ins.operands[3].immediate)
		if n < 0 || n >= bits { return false }
		a := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		b := arm64_read_operand(mut f, block, &ins.operands[2], bits, address)
		value := if n == 0 {
			b
		} else {
			lo := binary(mut f, block, .lshr, b, constant(mut f, block, u64(n), bits, address), bits, address)
			hi := binary(mut f, block, .shl, a, constant(mut f, block, u64(bits - n), bits, address), bits, address)
			binary(mut f, block, .bor, hi, lo, bits, address)
		}
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	if *name in ['clz', 'cls', 'rbit', 'rev', 'rev16', 'rev32'] && ins.visible_count == 2 {
		a := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		mut value := -1
		if *name == 'clz' {
			value = unary(mut f, block, .clz, a, bits, address)
		} else if *name == 'cls' {
			sign := binary(mut f, block, .ashr, a, constant(mut f, block, u64(bits - 1), bits, address), bits, address)
			x := binary(mut f, block, .bxor, a, sign, bits, address)
			value = binary(mut f, block, .sub, unary(mut f, block, .clz, x, bits, address), constant(mut f, block, 1, bits, address), bits, address)
		} else if *name == 'rbit' {
			value = constant(mut f, block, 0, bits, address)
			for index in 0 .. bits {
				bit := f.append(block, ir.Inst{ op: .extract, bits: 1, a: a, imm: u64(index), address: address })
				value = f.append(block, ir.Inst{ op: .insert, bits: bits, a: value, b: bit, imm: u64(bits - index - 1), address: address })
			}
		} else {
			width := if *name == 'rev16' {
				16
			} else if *name == 'rev32' {
				32
			} else {
				bits
			}
			value = constant(mut f, block, 0, bits, address)
			for index in 0 .. bits / width {
				part := f.append(block, ir.Inst{ op: .extract, bits: width, a: a, imm: u64(index * width), address: address })
				swapped := unary(mut f, block, .bswap, part, width, address)
				value = f.append(block, ir.Inst{ op: .insert, bits: bits, a: value, b: swapped, imm: u64(index * width), address: address })
			}
		}
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	return false
}

fn arm64_system_register(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.mnemonic !in ['mrs', 'msr'] || ins.visible_count != 2 { return false }
	read := ins.mnemonic == 'mrs'
	system := &ins.operands[if read { 1 } else { 0 }]
	reg := &ins.operands[if read { 0 } else { 1 }]
	if system.kind != .imm || system.immediate != 0xda10 || reg.kind != .reg { return false }
	address := ins.address
	if read {
		mut value := constant(mut f, block, 0, 64, address)
		for i, root in [x86.arm_n, x86.arm_z, x86.arm_c, x86.arm_v] {
			flag := read_root(mut f, block, root, 1, address)
			value = f.append(block, ir.Inst{ op: .insert, bits: 64, a: value, b: flag, imm: u64(31 - i), address: address })
		}
		arm64_write_register(mut f, block, reg.reg, value, address)
	} else {
		value := arm64_read_register(mut f, block, reg.reg, address)
		for i, root in [x86.arm_n, x86.arm_z, x86.arm_c, x86.arm_v] {
			flag := f.append(block, ir.Inst{ op: .extract, bits: 1, a: value, imm: u64(31 - i), address: address })
			set_root(mut f, block, root, flag, 1, address)
		}
	}
	return true
}

fn arm64_divide(mut f ir.Function, block int, a int, b int, bits int, signed bool, address u64) int {
	zero := constant(mut f, block, 0, bits, address)
	one := constant(mut f, block, 1, bits, address)
	by_zero := binary(mut f, block, .eq, b, zero, 1, address)
	mut exceptional := by_zero
	mut overflow := -1
	if signed {
		min_value := constant(mut f, block, u64(1) << (bits - 1), bits, address)
		minus_one := constant(mut f, block, ir.width_mask(bits), bits, address)
		is_min := binary(mut f, block, .eq, a, min_value, 1, address)
		is_minus_one := binary(mut f, block, .eq, b, minus_one, 1, address)
		overflow = binary(mut f, block, .band, is_min, is_minus_one, 1, address)
		exceptional = binary(mut f, block, .bor, by_zero, overflow, 1, address)
	}
	// IR integer division traps. AArch64 instead returns zero for a zero
	// divisor and wraps MIN/-1, so ensure even eager evaluation stays defined.
	safe_divisor := select_value(mut f, block, exceptional, one, b, bits, address)
	mut value := binary(mut f, block, if signed { ir.Op.sdiv } else { ir.Op.udiv }, a, safe_divisor, bits, address)
	if signed { value = select_value(mut f, block, overflow, a, value, bits, address) }
	return select_value(mut f, block, by_zero, zero, value, bits, address)
}

fn arm64_bitfield(mut f ir.Function, block int, ins &x86.Instruction) bool {
	bits := ins.operands[0].width
	r := int(ins.operands[2].immediate)
	s := int(ins.operands[3].immediate)
	if r < 0 || s < 0 || r >= bits || s >= bits { return false }
	address := ins.address
	src := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
	width := if s >= r { s - r + 1 } else { s + 1 }
	start := if s >= r { r } else { 0 }
	dest := if s >= r { 0 } else { bits - r }
	part := f.append(block, ir.Inst{ op: .extract, bits: width, a: src, imm: u64(start), address: address })
	mut value := if ins.mnemonic == 'bfm' {
		old := arm64_read_register(mut f, block, ins.operands[0].reg, address)
		f.append(block, ir.Inst{ op: .insert, bits: bits, a: old, b: part, imm: u64(dest), address: address })
	} else {
		fit(mut f, block, part, bits, ins.mnemonic == 'sbfm', address)
	}
	if ins.mnemonic != 'bfm' && dest != 0 {
		value = binary(mut f, block, .shl, value, constant(mut f, block, u64(dest), bits, address), bits, address)
	}
	arm64_write_register(mut f, block, ins.operands[0].reg, value, address)
	return true
}
