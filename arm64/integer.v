// SPDX-License-Identifier: MIT
module arm64

import x86

fn shift_kind(number u32) x86.ShiftKind {
	return [x86.ShiftKind.lsl, .lsr, .asr, .ror][number & 3]
}

fn extend_kind(number u32) x86.ExtendKind {
	return [x86.ExtendKind.uxtb, .uxth, .uxtw, .uxtx, .sxtb, .sxth, .sxtw, .sxtx][number & 7]
}

fn mask(bits int) u64 { return if bits == 64 { ~u64(0) } else { (u64(1) << bits) - 1 } }

// DecodeBitMasks for the logical-immediate encoding. Reserved masks are rejected.
fn logical_mask(n u32, imms u32, immr u32, bits int) ?u64 {
	if bits == 32 && n != 0 { return none }
	selector := (n << 6) | ((~imms) & 63)
	mut length := -1
	for bit in 0 .. 7 { if selector & (u32(1) << bit) != 0 { length = bit } }
	if length < 1 { return none }
	size := 1 << length
	levels := u32(size - 1)
	s := int(imms & levels)
	r := int(immr & levels)
	if s == size - 1 || size > bits { return none }
	value := mask(s + 1)
	rotated := if r == 0 { value } else { ((value >> r) | (value << (size - r))) & mask(size) }
	mut result := u64(0)
	for position := 0; position < bits; position += size { result |= rotated << position }
	return result
}

fn (mut d Decoded) integer() bool {
	w := d.word
	bits := if w >> 31 != 0 { 64 } else { 32 }
	rd := w & 31
	rn := (w >> 5) & 31
	rm := (w >> 16) & 31
	if w & 0x1f000000 == 0x10000000 {
		offset := signed_offset(((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3), 21)
		page := w >> 31 != 0
		d.mnemonic = if page { 'adrp' } else { 'adr' }
		value := pc_offset(if page { d.address & ~u64(4095) } else { d.address }, if page {
			offset * 4096
		} else {
			offset
		})
		d.operands = [reg_operand(gpr(rd, 64, false), false, true), imm_operand(value, 64)]
		return true
	}
	if w & 0x1f800000 == 0x11000000 {
		d.sets_flags = w & 0x20000000 != 0
		d.mnemonic = if w & 0x40000000 != 0 {
			if d.sets_flags { 'subs' } else { 'sub' }
		} else {
			if d.sets_flags { 'adds' } else { 'add' }
		}
		value := u64((w >> 10) & 4095) << if w & 0x00400000 != 0 { 12 } else { 0 }
		d.operands = [reg_operand(gpr(rd, bits, !d.sets_flags), false, true),
			reg_operand(gpr(rn, bits, true), true, false), imm_operand(value, bits)]
		return true
	}
	if w & 0x1f800000 == 0x12000000 {
		value := logical_mask((w >> 22) & 1, (w >> 10) & 63, (w >> 16) & 63, bits) or { return false }
		opcode := (w >> 29) & 3
		d.mnemonic = ['and', 'orr', 'eor', 'ands'][opcode]
		d.sets_flags = opcode == 3
		d.operands = [reg_operand(gpr(rd, bits, !d.sets_flags), false, true),
			reg_operand(gpr(rn, bits, false), true, false), imm_operand(value, bits)]
		return true
	}
	if w & 0x1f800000 == 0x12800000 {
		opcode := (w >> 29) & 3
		half := int((w >> 21) & 3)
		if opcode == 1 || (bits == 32 && half >= 2) { return false }
		d.mnemonic = if opcode == 0 {
			'movn'
		} else if opcode == 2 {
			'movz'
		} else {
			'movk'
		}
		d.operands = [reg_operand(gpr(rd, bits, false), opcode == 3, true),
			x86.Operand{ kind: .imm, width: bits, immediate: u64((w >> 5) & 0xffff), shift_kind: .lsl, shift: half * 16, visible: true, read: true }]
		return true
	}
	if w & 0x1f800000 == 0x13000000 {
		opcode := (w >> 29) & 3
		immr := (w >> 16) & 63
		imms := (w >> 10) & 63
		if opcode == 3 || (w >> 22) & 1 != w >> 31 || (bits == 32 && (immr >= 32 || imms >= 32)) {
			return false
		}
		d.mnemonic = ['sbfm', 'bfm', 'ubfm'][opcode]
		d.operands = [reg_operand(gpr(rd, bits, false), opcode == 1, true),
			reg_operand(gpr(rn, bits, false), true, false), imm_operand(immr, 6), imm_operand(imms, 6)]
		return true
	}
	if w & 0x7fa00000 == 0x13800000 {
		amount := (w >> 10) & 63
		if (w >> 22) & 1 != w >> 31 || (bits == 32 && amount >= 32) { return false }
		d.three('extr', bits)
		d.operands << imm_operand(amount, 6)
		return true
	}
	if w & 0x1f200000 == 0x0b000000 {
		shift := int((w >> 10) & 63)
		kind := (w >> 22) & 3
		if kind == 3 || (bits == 32 && shift >= 32) { return false }
		d.sets_flags = w & 0x20000000 != 0
		d.mnemonic = if w & 0x40000000 != 0 {
			if d.sets_flags { 'subs' } else { 'sub' }
		} else {
			if d.sets_flags { 'adds' } else { 'add' }
		}
		d.operands = [reg_operand(gpr(rd, bits, false), false, true),
			reg_operand(gpr(rn, bits, false), true, false),
			x86.Operand{ kind: .reg, reg: gpr(rm, bits, false), width: bits, read: true, visible: true, shift_kind: shift_kind(kind), shift: shift }]
		return true
	}
	if w & 0x1fe00000 == 0x0b200000 {
		shift := int((w >> 10) & 7)
		extension := (w >> 13) & 7
		if shift > 4 { return false }
		d.sets_flags = w & 0x20000000 != 0
		d.mnemonic = if w & 0x40000000 != 0 {
			if d.sets_flags { 'subs' } else { 'sub' }
		} else {
			if d.sets_flags { 'adds' } else { 'add' }
		}
		source_bits := if bits == 64 && extension in [u32(3), 7] { 64 } else { 32 }
		d.operands = [reg_operand(gpr(rd, bits, !d.sets_flags), false, true),
			reg_operand(gpr(rn, bits, true), true, false),
			x86.Operand{ kind: .reg, reg: gpr(rm, source_bits, false), width: source_bits, read: true, visible: true, extend: extend_kind(extension), shift: shift }]
		return true
	}
	if w & 0x1f000000 == 0x0a000000 {
		opcode := (w >> 29) & 3
		inverted := w & 0x00200000 != 0
		shift := int((w >> 10) & 63)
		if bits == 32 && shift >= 32 { return false }
		d.mnemonic = if inverted {
			['bic', 'orn', 'eon', 'bics'][opcode]
		} else {
			['and', 'orr', 'eor', 'ands'][opcode]
		}
		d.sets_flags = opcode == 3
		d.operands = [reg_operand(gpr(rd, bits, false), false, true),
			reg_operand(gpr(rn, bits, false), true, false),
			x86.Operand{ kind: .reg, reg: gpr(rm, bits, false), width: bits, read: true, visible: true, shift_kind: shift_kind((w >> 22) & 3), shift: shift }]
		return true
	}
	if w & 0x1fe0fc00 == 0x1a000000 {
		d.sets_flags = w & 0x20000000 != 0
		d.reads_flags = true
		d.three(if w & 0x40000000 != 0 {
			if d.sets_flags { 'sbcs' } else { 'sbc' }
		} else {
			if d.sets_flags { 'adcs' } else { 'adc' }
		}, bits)
		return true
	}
	if w & 0x3fe00800 == 0x1a800000 {
		d.condition = int((w >> 12) & 15)
		d.reads_flags = true
		opcode := ((w >> 29) & 2) | ((w >> 10) & 1)
		d.three(['csel', 'csinc', 'csinv', 'csneg'][opcode], bits)
		return true
	}
	if w & 0x3fe00410 == 0x3a400000 {
		d.condition = int((w >> 12) & 15)
		d.reads_flags = true
		d.sets_flags = true
		d.mnemonic = if w & 0x40000000 != 0 { 'ccmp' } else { 'ccmn' }
		d.operands = [reg_operand(gpr(rn, bits, false), true, false), if w & 0x800 != 0 {
			imm_operand(rm, bits)
		} else {
			reg_operand(gpr(rm, bits, false), true, false)
		}, imm_operand(w & 15, 4)]
		return true
	}
	if w & 0x7fe00000 == 0x1ac00000 {
		opcode := (w >> 10) & 63
		name := match opcode {
			2 { 'udiv' }
			3 { 'sdiv' }
			8 { 'lslv' }
			9 { 'lsrv' }
			10 { 'asrv' }
			11 { 'rorv' }
			else { '' }
		}
		if name.len == 0 { return false }
		d.three(name, bits)
		return true
	}
	if w & 0x7fff0000 == 0x5ac00000 {
		opcode := (w >> 10) & 63
		name := match opcode {
			0 { 'rbit' }
			1 { 'rev16' }
			2 {
				if bits == 64 { 'rev32' } else { 'rev' }
			}
			3 {
				if bits == 64 { 'rev' } else { '' }
			}
			4 { 'clz' }
			5 { 'cls' }
			else { '' }
		}
		if name.len == 0 { return false }
		d.mnemonic = name
		d.operands = [reg_operand(gpr(rd, bits, false), false, true),
			reg_operand(gpr(rn, bits, false), true, false)]
		return true
	}
	if w & 0x7fe00000 == 0x1b000000 {
		d.three(if w & 0x8000 != 0 { 'msub' } else { 'madd' }, bits)
		d.operands << reg_operand(gpr((w >> 10) & 31, bits, false), true, false)
		return true
	}
	if w & 0xffe00000 in [u32(0x9b200000), 0x9ba00000] {
		d.mnemonic = if w & 0x00800000 != 0 {
			if w & 0x8000 != 0 { 'umsubl' } else { 'umaddl' }
		} else {
			if w & 0x8000 != 0 { 'smsubl' } else { 'smaddl' }
		}
		d.operands = [reg_operand(gpr(rd, 64, false), false, true),
			reg_operand(gpr(rn, 32, false), true, false), reg_operand(gpr(rm, 32, false), true, false),
			reg_operand(gpr((w >> 10) & 31, 64, false), true, false)]
		return true
	}
	if w & 0xffe0fc00 in [u32(0x9b407c00), 0x9bc07c00] {
		d.three(if w & 0x00800000 != 0 { 'umulh' } else { 'smulh' }, 64)
		return true
	}
	return false
}
