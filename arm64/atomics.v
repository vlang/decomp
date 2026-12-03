// SPDX-License-Identifier: MIT
// Scalar LSE and exclusive encodings. Exclusive reservation semantics remain
// explicit unlifted effects; their register/memory dependencies are bounded.
module arm64

import x86

fn atomic_suffix(bits int) string {
	return if bits == 8 {
		'b'
	} else if bits == 16 {
		'h'
	} else {
		''
	}
}

fn atomic_order_name(acquire bool, release bool) string {
	return if acquire && release {
		'al'
	} else if acquire {
		'a'
	} else if release {
		'l'
	} else {
		''
	}
}

fn (mut d Decoded) atomics() bool {
	w := d.word
	bits := 8 << (w >> 30)
	reg_bits := if bits == 64 { 64 } else { 32 }
	memory := x86.Operand{ kind: .memory, width: bits, mem: x86.Memory{ base: gpr((w >> 5) & 31, 64, true), address_width: 64 }, read: true, write: true, visible: true }
	if w & 0x3f200c00 == 0x38200000 {
		op := int((w >> 12) & 15)
		if op > 8 { return false }
		names := ['ldadd', 'ldclr', 'ldeor', 'ldset', 'ldsmax', 'ldsmin', 'ldumax', 'ldumin', 'swp']
		d.mnemonic = names[op] + atomic_order_name(w & 0x00800000 != 0, w & 0x00400000 != 0) + atomic_suffix(bits)
		d.operands = [reg_operand(gpr((w >> 16) & 31, reg_bits, false), true, false),
			reg_operand(gpr(w & 31, reg_bits, false), false, true), memory]
		return true
	}
	if w & 0x3fa07c00 == 0x08a07c00 {
		d.mnemonic = 'cas' + atomic_order_name(w & 0x00400000 != 0, w & 0x00008000 != 0) + atomic_suffix(bits)
		d.operands = [reg_operand(gpr((w >> 16) & 31, reg_bits, false), true, true),
			reg_operand(gpr(w & 31, reg_bits, false), true, false), memory]
		return true
	}
	if w & 0x3fff7c00 == 0x085f7c00 {
		d.mnemonic = (if w & 0x8000 != 0 { 'ldaxr' } else { 'ldxr' }) + atomic_suffix(bits)
		d.operands = [reg_operand(gpr(w & 31, reg_bits, false), false, true),
			x86.Operand{ ...memory, write: false }]
		return true
	}
	if w & 0x3fe07c00 == 0x08007c00 {
		d.mnemonic = (if w & 0x8000 != 0 { 'stlxr' } else { 'stxr' }) + atomic_suffix(bits)
		d.operands = [reg_operand(gpr((w >> 16) & 31, 32, false), false, true),
			reg_operand(gpr(w & 31, reg_bits, false), true, false), memory]
		// Architecturally constrained-unpredictable overlapping status storage
		// stays conservative; never invent a particular success/status value.
		if d.operands[0].reg.root() >= 0 && (d.operands[0].reg.root() == d.operands[1].reg.root() || (memory.mem.base != .arm_sp && d.operands[0].reg.root() == memory.mem.base.root())) {
			d.unknown = true
		}
		return true
	}
	if w & 0xfffff0ff == 0xd503305f {
		d.mnemonic = 'clrex'
		d.operands = [x86.Operand{ kind: .imm, width: 4, immediate: (w >> 8) & 15, read: true, visible: (w >> 8) & 15 != 15 }]
		return true
	}
	return false
}
