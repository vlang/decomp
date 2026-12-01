// SPDX-License-Identifier: MIT
module arm64

fn fp_imm(value u32, bits int) u64 {
	exponent_bits := if bits == 64 { 11 } else { 8 }
	fraction_bits := bits - exponent_bits - 1
	b := (value >> 6) & 1
	exponent := ((b ^ 1) << (exponent_bits - 1)) | (if b != 0 {
		((u32(1) << (exponent_bits - 3)) - 1) << 2
	} else {
		u32(0)
	}) | ((value >> 4) & 3)
	return u64(value >> 7) << (bits - 1) | u64(exponent) << fraction_bits | u64(value & 15) << (fraction_bits - 4)
}

fn (mut d Decoded) fp_two(name string, bits int) {
	d.mnemonic = name
	d.operands = [reg_operand(vector_reg(d.word & 31, bits), false, true),
		reg_operand(vector_reg((d.word >> 5) & 31, bits), true, false)]
}

fn (mut d Decoded) fp_three(name string, bits int) {
	d.fp_two(name, bits)
	d.operands << reg_operand(vector_reg((d.word >> 16) & 31, bits), true, false)
}

fn (mut d Decoded) floating() bool {
	w := d.word
	float_type := (w >> 22) & 3
	if float_type > 1 { return false }
	bits := if float_type == 0 { 32 } else { 64 }
	if w & 0xff200c00 == 0x1e200800 {
		opcode := (w >> 12) & 15
		if opcode > 8 { return false }
		d.fp_three(['fmul', 'fdiv', 'fadd', 'fsub', 'fmax', 'fmin', 'fmaxnm', 'fminnm', 'fnmul'][opcode], bits)
		return true
	}
	if w & 0xff207c00 == 0x1e204000 {
		opcode := (w >> 15) & 63
		name := match opcode {
			0 { 'fmov' }
			1 { 'fabs' }
			2 { 'fneg' }
			3 { 'fsqrt' }
			8 { 'frintn' }
			9 { 'frintp' }
			10 { 'frintm' }
			11 { 'frintz' }
			12 { 'frinta' }
			14 { 'frintx' }
			15 { 'frinti' }
			else { '' }
		}
		if name.len > 0 {
			d.fp_two(name, bits)
			return true
		}
		if (opcode == 4 && bits == 64) || (opcode == 5 && bits == 32) {
			d.mnemonic = 'fcvt'
			d.operands = [
				reg_operand(vector_reg(w & 31, if opcode == 4 { 32 } else { 64 }), false, true),
				reg_operand(vector_reg((w >> 5) & 31, bits), true, false),
			]
			return true
		}
		return false
	}
	if w & 0xff201fe0 == 0x1e201000 {
		d.mnemonic = 'fmov'
		d.operands = [reg_operand(vector_reg(w & 31, bits), false, true),
			imm_operand(fp_imm((w >> 13) & 255, bits), bits)]
		return true
	}
	if w & 0xff20fc07 == 0x1e202000 {
		zero := w & 8 != 0
		if zero && (w >> 16) & 31 != 0 { return false }
		d.mnemonic = if w & 16 != 0 { 'fcmpe' } else { 'fcmp' }
		d.sets_flags = true
		d.operands = [reg_operand(vector_reg((w >> 5) & 31, bits), true, false), if zero {
			imm_operand(0, bits)
		} else {
			reg_operand(vector_reg((w >> 16) & 31, bits), true, false)
		}]
		return true
	}
	if w & 0xff200c00 == 0x1e200400 {
		d.mnemonic = if w & 16 != 0 { 'fccmpe' } else { 'fccmp' }
		d.sets_flags = true
		d.reads_flags = true
		d.condition = int((w >> 12) & 15)
		d.operands = [reg_operand(vector_reg((w >> 5) & 31, bits), true, false),
			reg_operand(vector_reg((w >> 16) & 31, bits), true, false), imm_operand(w & 15, 4)]
		return true
	}
	if w & 0xff200c00 == 0x1e200c00 {
		d.fp_three('fcsel', bits)
		d.condition = int((w >> 12) & 15)
		d.reads_flags = true
		return true
	}
	if w & 0xff000000 == 0x1f000000 {
		opcode := ((w >> 20) & 2) | ((w >> 15) & 1)
		d.fp_three(['fmadd', 'fmsub', 'fnmadd', 'fnmsub'][opcode], bits)
		d.operands << reg_operand(vector_reg((w >> 10) & 31, bits), true, false)
		return true
	}
	if w & 0x7f20fc00 == 0x1e200000 {
		int_bits := if w >> 31 == 0 { 32 } else { 64 }
		opcode := (w >> 16) & 31
		dst := w & 31
		src := (w >> 5) & 31
		if opcode in [u32(6), 7] {
			if int_bits != bits { return false }
			d.mnemonic = 'fmov'
			d.operands = if opcode == 6 {
				[reg_operand(gpr(dst, int_bits, false), false, true),
					reg_operand(vector_reg(src, bits), true, false)]
			} else {
				[reg_operand(vector_reg(dst, bits), false, true),
					reg_operand(gpr(src, int_bits, false), true, false)]
			}
			return true
		}
		if opcode in [u32(2), 3] {
			d.mnemonic = if opcode == 2 { 'scvtf' } else { 'ucvtf' }
			d.operands = [reg_operand(vector_reg(dst, bits), false, true),
				reg_operand(gpr(src, int_bits, false), true, false)]
			return true
		}
		name := match opcode {
			0 { 'fcvtns' }
			1 { 'fcvtnu' }
			4 { 'fcvtas' }
			5 { 'fcvtau' }
			8 { 'fcvtps' }
			9 { 'fcvtpu' }
			16 { 'fcvtms' }
			17 { 'fcvtmu' }
			24 { 'fcvtzs' }
			25 { 'fcvtzu' }
			else { '' }
		}
		if name.len == 0 { return false }
		d.mnemonic = name
		d.operands = [reg_operand(gpr(dst, int_bits, false), false, true),
			reg_operand(vector_reg(src, bits), true, false)]
		return true
	}
	return false
}
