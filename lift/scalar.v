module lift

import ir
import x86

fn lift_stack(mut f ir.Function, block int, ins &x86.Instruction) bool {
	address := ins.address
	if ins.mnemonic == 'leave' {
		if ins.operand_width != 64 { return false }
		base := read_root(mut f, block, 5, 64, address)
		value := unary(mut f, block, .load, base, 64, address)
		amount := constant(mut f, block, 8, 64, address)
		set_root(mut f, block, 5, value, 64, address)
		set_root(mut f, block, 4, binary(mut f, block, .add, base, amount, 64, address), 64, address)
		return true
	}
	if ins.visible_count != 1 { return false }
	op := &ins.operands[0]
	bits := if op.width == 16 { 16 } else { 64 }
	amount := constant(mut f, block, u64(bits / 8), 64, address)
	sp := read_root(mut f, block, 4, 64, address)
	if ins.mnemonic == 'push' {
		value := read_operand(mut f, block, op, bits, address)
		next := binary(mut f, block, .sub, sp, amount, 64, address)
		set_root(mut f, block, 4, next, 64, address)
		binary(mut f, block, .store, next, value, bits, address)
	} else {
		value := unary(mut f, block, .load, sp, bits, address)
		next := binary(mut f, block, .add, sp, amount, 64, address)
		set_root(mut f, block, 4, next, 64, address)
		write_operand(mut f, block, op, value, address)
	}
	return true
}

fn lift_multiply(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.visible_count < 1 || ins.visible_count > 3 { return false }
	address := ins.address
	dst := &ins.operands[0]
	bits := dst.width
	signed := ins.mnemonic == 'imul'
	if bits !in [8, 16, 32, 64] { return false }
	implicit := ins.visible_count == 1
	acc := match bits {
		8 { x86.Register.al }
		16 { x86.Register.ax }
		32 { x86.Register.eax }
		else { x86.Register.rax }
	}
	a := if implicit {
		read_register(mut f, block, acc, address)
	} else if ins.visible_count == 3 {
		read_operand(mut f, block, &ins.operands[1], bits, address)
	} else {
		read_operand(mut f, block, dst, bits, address)
	}
	b := if implicit {
		read_operand(mut f, block, dst, bits, address)
	} else {
		read_operand(mut f, block, &ins.operands[ins.visible_count - 1], bits, address)
	}
	low := binary(mut f, block, .mul, a, b, bits, address)
	high := binary(mut f, block, if signed { ir.Op.mul_hi_s } else { ir.Op.mul_hi_u }, a, b, bits, address)
	zero := constant(mut f, block, 0, bits, address)
	mut expected := zero
	if signed {
		count := constant(mut f, block, u64(bits - 1), bits, address)
		expected = binary(mut f, block, .ashr, low, count, bits, address)
	}
	overflow := binary(mut f, block, .ne, high, expected, 1, address)
	set_root(mut f, block, 16, overflow, 1, address)
	set_root(mut f, block, 21, overflow, 1, address)
	for flag in [17, 18, 19, 20] { undefined_flag(mut f, block, flag, address) }
	if implicit {
		if bits == 8 {
			both := binary(mut f, block, .concat, high, low, 16, address)
			write_operand(mut f, block, &x86.Operand{ kind: .reg, reg: .ax, width: 16 }, both, address)
		} else {
			upper := match bits {
				16 { x86.Register.dx }
				32 { x86.Register.edx }
				else { x86.Register.rdx }
			}
			write_operand(mut f, block, &x86.Operand{ kind: .reg, reg: acc, width: bits }, low, address)
			write_operand(mut f, block, &x86.Operand{ kind: .reg, reg: upper, width: bits }, high, address)
		}
	} else {
		write_operand(mut f, block, dst, low, address)
	}
	return true
}

// Match fd-x86::zero_count: the operand has already been read, but an
// immediate whose masked count is zero does not write memory or flags. A
// 32-bit register destination still clears the upper half of its root.
fn zero_immediate_shift(mut f ir.Function, block int, ins &x86.Instruction, count_index int, value int) bool {
	dst := &ins.operands[0]
	count := &ins.operands[count_index]
	mask := if dst.width == 64 { u64(63) } else { u64(31) }
	if count.kind != .imm || count.immediate & mask != 0 { return false }
	if dst.kind == .reg && dst.width == 32 {
		write_operand(mut f, block, dst, value, ins.address)
	}
	return true
}

fn lift_shift(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.visible_count != 2 { return false }
	address := ins.address
	dst := &ins.operands[0]
	bits := dst.width
	a := read_operand(mut f, block, dst, bits, address)
	if zero_immediate_shift(mut f, block, ins, 1, a) { return true }
	raw := read_operand(mut f, block, &ins.operands[1], bits, address)
	mask := constant(mut f, block, if bits == 64 { 63 } else { 31 }, bits, address)
	count := binary(mut f, block, .band, raw, mask, bits, address)
	rotate := ins.mnemonic in ['rol', 'ror']
	zero := constant(mut f, block, 0, bits, address)
	one := constant(mut f, block, 1, bits, address)
	active := binary(mut f, block, .ne, count, zero, 1, address)
	single := binary(mut f, block, .eq, count, one, 1, address)
	op := match ins.mnemonic {
		'shl', 'sal' { ir.Op.shl }
		'shr' { ir.Op.lshr }
		'sar' { ir.Op.ashr }
		'rol' { ir.Op.rol }
		else { ir.Op.ror }
	}
	result := binary(mut f, block, op, a, count, bits, address)
	old_cf := read_root(mut f, block, 16, 1, address)
	old_of := read_root(mut f, block, 21, 1, address)
	mut cf := -1
	if rotate {
		cf = f.append(block, ir.Inst{
			op:      .extract
			a:       result
			bits:    1
			imm:     if ins.mnemonic == 'rol' {
				u64(0)
			} else {
				u64(bits - 1)
			}
			address: address
		})
	} else {
		before_count := binary(mut f, block, .sub, count, one, bits, address)
		before := binary(mut f, block, op, a, before_count, bits, address)
		cf = f.append(block, ir.Inst{
			op:      .extract
			a:       before
			bits:    1
			imm:     if ins.mnemonic in [
				'shl',
				'sal',
			] {
				u64(bits - 1)
			} else {
				u64(0)
			}
			address: address
		})
		if ins.mnemonic != 'sar' {
			width := constant(mut f, block, u64(bits), bits, address)
			valid := binary(mut f, block, .ult, count, width, 1, address)
			undef := f.append(block, ir.Inst{ op: .undef, bits: 1, address: address })
			cf = select_value(mut f, block, valid, cf, undef, 1, address)
		}
	}
	set_root(mut f, block, 16, select_value(mut f, block, active, cf, old_cf, 1, address), 1, address)
	msb := f.append(block, ir.Inst{ op: .extract, a: result, bits: 1, imm: u64(bits - 1), address: address })
	mut of := constant(mut f, block, 0, 1, address)
	if ins.mnemonic in ['shl', 'sal', 'rol'] {
		of = binary(mut f, block, .bxor, msb, cf, 1, address)
	} else if ins.mnemonic == 'shr' {
		of = f.append(block, ir.Inst{ op: .extract, a: a, bits: 1, imm: u64(bits - 1), address: address })
	} else if ins.mnemonic == 'ror' {
		second := f.append(block, ir.Inst{ op: .extract, a: result, bits: 1, imm: u64(bits - 2), address: address })
		of = binary(mut f, block, .bxor, msb, second, 1, address)
	}
	undefined := f.append(block, ir.Inst{ op: .undef, bits: 1, address: address })
	of = select_value(mut f, block, single, of, undefined, 1, address)
	set_root(mut f, block, 21, select_value(mut f, block, active, of, old_of, 1, address), 1, address)
	if !rotate {
		for flag in [17, 18, 19, 20] {
			old := read_root(mut f, block, flag, 1, address)
			new := match flag {
				17 { unary(mut f, block, .parity, result, 1, address) }
				19 { binary(mut f, block, .eq, result, zero, 1, address) }
				20 { msb }
				else { f.append(block, ir.Inst{ op: .undef, bits: 1, address: address }) }
			}
			set_root(mut f, block, flag, select_value(mut f, block, active, new, old, 1, address), 1, address)
		}
	}
	write_operand(mut f, block, dst, result, address)
	return true
}

fn lift_bitcount(mut f ir.Function, block int, ins &x86.Instruction) bool {
	address := ins.address
	dst := &ins.operands[0]
	bits := dst.width
	a := read_operand(mut f, block, &ins.operands[1], bits, address)
	zero := constant(mut f, block, 0, bits, address)
	is_zero := binary(mut f, block, .eq, a, zero, 1, address)
	op := match ins.mnemonic {
		'popcnt' { ir.Op.popcount }
		'lzcnt', 'bsr' { ir.Op.clz }
		else { ir.Op.ctz }
	}
	mut value := unary(mut f, block, op, a, bits, address)
	if ins.mnemonic == 'bsr' {
		last := constant(mut f, block, u64(bits - 1), bits, address)
		value = binary(mut f, block, .sub, last, value, bits, address)
	}
	if ins.mnemonic in ['bsf', 'bsr'] {
		undef := f.append(block, ir.Inst{ op: .undef, bits: bits, address: address })
		value = select_value(mut f, block, is_zero, undef, value, bits, address)
		set_root(mut f, block, 19, is_zero, 1, address)
		for flag in [16, 17, 18, 20, 21] { undefined_flag(mut f, block, flag, address) }
	} else if ins.mnemonic == 'popcnt' {
		set_root(mut f, block, 19, is_zero, 1, address)
		for flag in [16, 17, 18, 20, 21] {
			set_root(mut f, block, flag, constant(mut f, block, 0, 1, address), 1, address)
		}
	} else {
		set_root(mut f, block, 16, is_zero, 1, address)
		set_root(mut f, block, 19, binary(mut f, block, .eq, value, zero, 1, address), 1, address)
		for flag in [17, 18, 20, 21] { undefined_flag(mut f, block, flag, address) }
	}
	write_operand(mut f, block, dst, value, address)
	return true
}
