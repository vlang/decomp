// SPDX-License-Identifier: MIT
// AVX-512 opmask instructions operate on independent architectural K registers.
module lift

import ir
import x86

fn is_opmask(reg x86.Register) bool {
	return int(reg) >= int(x86.Register.k0) && int(reg) <= int(x86.Register.k7)
}

fn opmask_write(mut f ir.Function, block int, reg x86.Register, value int, address u64) {
	set_root(mut f, block, reg.root(), fit(mut f, block, value, 64, false, address), 64, address)
}

fn lift_opmask(mut f ir.Function, block int, ins &x86.Instruction) bool {
	name := &ins.mnemonic
	if ins.encoding != .vex || ins.locked || ins.rep || ins.repne || !name.starts_with('k') || name.len < 3 {
		return false
	}
	bits := match (*name)[name.len - 1] {
		`b` { 8 }
		`w` { 16 }
		`d` { 32 }
		`q` { 64 }
		else { return false }
	}
	address := ins.address
	if name.starts_with('kmov') {
		if ins.visible_count != 2 { return false }
		dst := &ins.operands[0]
		src := &ins.operands[1]
		if !(dst.kind == .reg && is_opmask(dst.reg)) && !(src.kind == .reg && is_opmask(src.reg)) {
			return false
		}
		value := read_operand(mut f, block, src, bits, address)
		if dst.kind == .reg && is_opmask(dst.reg) {
			opmask_write(mut f, block, dst.reg, value, address)
		} else {
			write_operand(mut f, block, dst, value, address)
		}
		return true
	}
	if name.starts_with('ktest') || name.starts_with('kortest') {
		if ins.visible_count != 2 || !is_opmask(ins.operands[0].reg) || !is_opmask(ins.operands[1].reg) {
			return false
		}
		a := read_operand(mut f, block, &ins.operands[0], bits, address)
		b := read_operand(mut f, block, &ins.operands[1], bits, address)
		zero := constant(mut f, block, 0, bits, address)
		joined := binary(mut f, block, if name.starts_with('kortest') {
			ir.Op.bor
		} else {
			ir.Op.band
		}, a, b, bits, address)
		zf := binary(mut f, block, .eq, joined, zero, 1, address)
		cf := if name.starts_with('kortest') {
			binary(mut f, block, .eq, joined, constant(mut f, block, ir.width_mask(bits), bits, address), 1, address)
		} else {
			x := binary(mut f, block, .band, unary(mut f, block, .bit_not, a, bits, address), b, bits, address)
			binary(mut f, block, .eq, x, zero, 1, address)
		}
		set_root(mut f, block, x86.root_cf, cf, 1, address)
		set_root(mut f, block, x86.root_zf, zf, 1, address)
		for reg in [x86.root_pf, x86.root_af, x86.root_sf, x86.root_of] {
			set_root(mut f, block, reg, constant(mut f, block, 0, 1, address), 1, address)
		}
		return true
	}
	if ins.visible_count < 2 || !is_opmask(ins.operands[0].reg) || !is_opmask(ins.operands[1].reg) {
		return false
	}
	unary_op := name.starts_with('knot')
	shift := name.starts_with('kshiftl') || name.starts_with('kshiftr')
	unpack := name.starts_with('kunpck')
	if ins.visible_count != (if unary_op { 2 } else { 3 }) { return false }
	if !unary_op && (if shift {
		ins.operands[2].kind != .imm
	} else {
		!is_opmask(ins.operands[2].reg)
	}) {
		return false
	}
	if !unary_op && !shift && !unpack && !name.starts_with('kand') && !name.starts_with('kor') && !name.starts_with('kxor') && !name.starts_with('kxnor') && !name.starts_with('kadd') {
		return false
	}
	a := read_operand(mut f, block, &ins.operands[1], if unpack { bits / 2 } else { bits }, address)
	mut value := -1
	if unary_op {
		value = unary(mut f, block, .bit_not, a, bits, address)
	} else {
		b := read_operand(mut f, block, &ins.operands[2], if shift {
			8
		} else if unpack {
			bits / 2
		} else {
			bits
		}, address)
		if unpack {
			value = f.append(block, ir.Inst{ op: .concat, a: a, b: b, bits: bits, address: address })
		} else if shift {
			value = binary(mut f, block, if name.starts_with('kshiftl') {
				ir.Op.shl
			} else {
				ir.Op.lshr
			}, a, b, bits, address)
		} else {
			left := if name.starts_with('kandn') {
				unary(mut f, block, .bit_not, a, bits, address)
			} else {
				a
			}
			op := if name.starts_with('kand') {
				ir.Op.band
			} else if name.starts_with('kor') {
				ir.Op.bor
			} else if name.starts_with('kadd') {
				ir.Op.add
			} else {
				ir.Op.bxor
			}
			value = binary(mut f, block, op, left, b, bits, address)
			if name.starts_with('kxnor') {
				value = unary(mut f, block, .bit_not, value, bits, address)
			}
		}
	}
	opmask_write(mut f, block, ins.operands[0].reg, value, address)
	return true
}
