// SPDX-License-Identifier: MIT
module arm64

fn (mut d Decoded) vector_three(name string, bits int, old_destination bool) {
	d.mnemonic = name
	d.operands = [reg_operand(vector_reg(d.word & 31, bits), old_destination, true),
		reg_operand(vector_reg((d.word >> 5) & 31, bits), true, false),
		reg_operand(vector_reg((d.word >> 16) & 31, bits), true, false)]
}

fn (mut d Decoded) vector() bool {
	w := d.word
	bits := if w & 0x40000000 != 0 { 128 } else { 64 }
	// FEAT_SHA3 EOR3 has three independent 128-bit inputs. Bit 15 and all
	// opcode bits are fixed; adjacent SHA3 encodings are different operations.
	if w & 0xffe08000 == 0xce000000 {
		d.vector_three('eor3', 128, false)
		d.operands << reg_operand(vector_reg((w >> 10) & 31, 128), true, false)
		return true
	}
	// Scalar DUP (MOV Dd, Vn.D[index] is its 64-bit alias). Unlike
	// vector DUP this writes one element and clears every higher vector bit.
	if w & 0xffe0fc00 == 0x5e000400 {
		imm5 := (w >> 16) & 31
		if imm5 == 0 { return false }
		mut size := 0
		for size < 4 && imm5 & (u32(1) << size) == 0 { size++ }
		if size > 3 { return false }
		element := 8 << size
		d.mnemonic = 'dup'
		d.operands = [reg_operand(vector_reg(w & 31, element), false, true),
			reg_operand(vector_reg((w >> 5) & 31, 128), true, false),
			imm_operand(imm5 >> (size + 1), 4)]
		return true
	}
	if w & 0xbf3ffc00 == 0x0e31b800 {
		size := int((w >> 22) & 3)
		if size == 3 || (size == 2 && bits == 64) { return false }
		d.mnemonic = 'addv'
		d.operands = [reg_operand(vector_reg(w & 31, 8 << size), false, true),
			reg_operand(vector_reg((w >> 5) & 31, bits), true, false)]
		return true
	}
	if d.vector_immediate(bits) || d.vector_permutation(bits) { return true }
	if w & 0x9f20fc00 == 0x0e201c00 {
		opcode := ((w >> 27) & 4) | ((w >> 22) & 3)
		d.vector_three(['and', 'bic', 'orr', 'orn', 'eor', 'bsl', 'bit', 'bif'][opcode], bits, opcode >= 5)
		return true
	}
	if w & 0x9f200400 == 0x0e200400 {
		opcode := (w >> 11) & 31
		unsigned := w & 0x20000000 != 0
		size := int((w >> 22) & 3)
		mut name := ''
		match opcode {
			6 { name = if unsigned { 'cmhi' } else { 'cmgt' } }
			7 { name = if unsigned { 'cmhs' } else { 'cmge' } }
			12 { name = if unsigned { 'umax' } else { 'smax' } }
			13 { name = if unsigned { 'umin' } else { 'smin' } }
			16 { name = if unsigned { 'sub' } else { 'add' } }
			17 { name = if unsigned { 'cmeq' } else { 'cmtst' } }
			19 {
				if !unsigned && size < 3 { name = 'mul' }
			}
			else {}
		}
		if name.len > 0 {
			if (bits == 64 && size == 3) || (opcode in [u32(12), 13] && size == 3) { return false }
			d.vector_three(name, bits, false)
			return true
		}
	}
	fp_family := w & 0xbfa0fc00
	fp_name := match fp_family {
		0x0e20d400 { 'fadd' }
		0x0ea0d400 { 'fsub' }
		0x2e20dc00 { 'fmul' }
		0x2e20fc00 { 'fdiv' }
		0x0e20f400 { 'fmax' }
		0x0ea0f400 { 'fmin' }
		0x0e20c400 { 'fmaxnm' }
		0x0ea0c400 { 'fminnm' }
		0x0e20e400 { 'fcmeq' }
		0x2ea0e400 { 'fcmgt' }
		0x2e20e400 { 'fcmge' }
		else { '' }
	}
	if fp_name.len > 0 {
		if bits == 64 && w & 0x00400000 != 0 { return false }
		d.vector_three(fp_name, bits, false)
		return true
	}
	if w & 0xbffffc00 == 0x2e205800 {
		d.mnemonic = 'not'
		d.operands = [reg_operand(vector_reg(w & 31, bits), false, true),
			reg_operand(vector_reg((w >> 5) & 31, bits), true, false)]
		return true
	}
	if w & 0xbfe08400 == 0x2e000000 {
		position := (w >> 11) & 15
		if bits == 64 && position >= 8 { return false }
		d.vector_three('ext', bits, false)
		d.operands << imm_operand(position, 4)
		return true
	}
	// Copy instructions encode the element width in the lowest set imm5 bit.
	if w & 0x9fe08400 == 0x0e000400 {
		imm5 := (w >> 16) & 31
		if imm5 == 0 { return false }
		mut size := 0
		for size < 4 && imm5 & (u32(1) << size) == 0 { size++ }
		if size > 3 { return false }
		element_bits := 8 << size
		lane := imm5 >> (size + 1)
		opcode := (w >> 11) & 15
		u := w & 0x20000000 != 0
		rd := w & 31
		rn := (w >> 5) & 31
		if !u && opcode == 1 {
			if element_bits > bits { return false }
			d.mnemonic = 'dup'
			d.operands = [reg_operand(vector_reg(rd, bits), false, true),
				reg_operand(gpr(rn, if element_bits == 64 { 64 } else { 32 }, false), true, false)]
			return true
		}
		if !u && opcode == 0 {
			if element_bits > bits { return false }
			d.mnemonic = 'dup'
			d.operands = [reg_operand(vector_reg(rd, bits), false, true),
				reg_operand(vector_reg(rn, 128), true, false), imm_operand(lane, 4)]
			return true
		}
		if !u && opcode in [u32(5), 7] {
			int_bits := if bits == 128 { 64 } else { 32 }
			if (opcode == 7 && element_bits != int_bits && (int_bits != 32 || element_bits > 32)) || (opcode == 5 && element_bits >= int_bits) {
				return false
			}
			d.mnemonic = if opcode == 7 { 'umov' } else { 'smov' }
			d.operands = [reg_operand(gpr(rd, int_bits, false), false, true),
				reg_operand(vector_reg(rn, 128), true, false), imm_operand(lane, 4)]
			return true
		}
		if !u && opcode == 3 && bits == 128 {
			d.mnemonic = 'ins'
			d.operands = [reg_operand(vector_reg(rd, 128), true, true),
				reg_operand(gpr(rn, if element_bits == 64 { 64 } else { 32 }, false), true, false),
				imm_operand(lane, 4)]
			return true
		}
		if u && bits == 128 {
			imm4 := (w >> 11) & 15
			if imm4 & ((u32(1) << size) - 1) != 0 { return false }
			d.mnemonic = 'ins'
			d.operands = [reg_operand(vector_reg(rd, 128), true, true),
				reg_operand(vector_reg(rn, 128), true, false), imm_operand(lane, 4),
				imm_operand(imm4 >> size, 4)]
			return true
		}
	}
	return false
}

fn (mut d Decoded) vector_immediate(bits int) bool {
	w := d.word
	if w & 0x9ff80c00 == 0x0f000400 {
		cmode := (w >> 12) & 15
		op := w & 0x20000000 != 0
		imm := u64(((w >> 16) & 7) << 5 | ((w >> 5) & 31))
		mut value := u64(0)
		mut name := if op { 'mvni' } else { 'movi' }
		mut old := false
		if cmode < 8 {
			part := imm << (8 * (cmode >> 1))
			value = part | part << 32
			if cmode & 1 != 0 {
				name = if op { 'bic' } else { 'orr' }
				old = true
			}
		} else if cmode < 12 {
			part := imm << (8 * ((cmode >> 1) & 1))
			value = part | part << 16 | part << 32 | part << 48
			if cmode & 1 != 0 {
				name = if op { 'bic' } else { 'orr' }
				old = true
			}
		} else if cmode < 14 {
			shift := if cmode == 12 { 8 } else { 16 }
			part := imm << shift | mask(shift)
			value = part | part << 32
		} else if cmode == 14 {
			name = 'movi'
			if op {
				for bit in 0 .. 8 {
					if imm & (u64(1) << bit) != 0 { value |= u64(255) << (bit * 8) }
				}
			} else {
				for bit in 0 .. 8 { value |= imm << (bit * 8) }
			}
		} else {
			name = 'fmov'
			if op {
				if bits != 128 { return false }
				value = fp_imm(u32(imm), 64)
			} else {
				part := fp_imm(u32(imm), 32)
				value = part | part << 32
			}
		}
		d.mnemonic = name
		d.operands = [reg_operand(vector_reg(w & 31, bits), old, true), imm_operand(value, 64)]
		return true
	}
	if w & 0x9f800400 == 0x0f000400 {
		immh := (w >> 19) & 15
		if immh == 0 { return false }
		mut size := 0
		for bit in 0 .. 4 { if immh & (u32(1) << bit) != 0 { size = bit } }
		element_bits := 8 << size
		if element_bits == 64 && bits == 64 { return false }
		encoded := int((w >> 16) & 127)
		opcode := (w >> 11) & 31
		unsigned := w & 0x20000000 != 0
		if opcode == 20 {
			if size == 3 { return false }
			prefix := if unsigned { 'u' } else { 's' }
			suffix := if bits == 128 { '2' } else { '' }
			d.mnemonic = '${prefix}shll${suffix}'
			d.operands = [reg_operand(vector_reg(w & 31, 128), false, true),
				reg_operand(vector_reg((w >> 5) & 31, bits), true, false),
				imm_operand(u64(encoded - element_bits), 6)]
			return true
		}
		name := match opcode {
			0 {
				if unsigned { 'ushr' } else { 'sshr' }
			}
			8 {
				if unsigned { 'sri' } else { '' }
			}
			10 {
				if unsigned { 'sli' } else { 'shl' }
			}
			else { '' }
		}
		if name.len == 0 { return false }
		amount := if opcode == 10 { encoded - element_bits } else { 2 * element_bits - encoded }
		d.mnemonic = name
		d.operands = [
			reg_operand(vector_reg(w & 31, bits), name in ['sli', 'sri'], true),
			reg_operand(vector_reg((w >> 5) & 31, bits), true, false),
			imm_operand(u64(amount), 7),
		]
		return true
	}
	return false
}
