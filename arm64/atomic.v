// SPDX-License-Identifier: MIT
module arm64

import x86

fn (mut d Decoded) atomic() bool {
	w := d.word
	size := int(w >> 30)
	cas := w & 0x3fa07c00 == 0x08a07c00
	mut acquire := w & 0x00400000 != 0
	mut release := w & 0x00008000 != 0
	mut name := 'cas'
	if !cas {
		if w & 0x3f200c00 != 0x38200000 { return false }
		op := int((w >> 12) & 15)
		if op > 8 { return false }
		name = ['ldadd', 'ldclr', 'ldeor', 'ldset', 'ldsmax', 'ldsmin', 'ldumax', 'ldumin', 'swp'][op]
		acquire = w & 0x00800000 != 0
		release = w & 0x00400000 != 0
	}
	if acquire { name += 'a' }
	if release { name += 'l' }
	d.mnemonic = name + match size {
		0 { 'b' }
		1 { 'h' }
		else { '' }
	}
	bits := if size == 3 { 64 } else { 32 }
	d.operands = [reg_operand(gpr((w >> 16) & 31, bits, false), true, cas),
		reg_operand(gpr(w & 31, bits, false), cas, !cas), x86.Operand{
			kind:    .memory
			width:   8 << size
			mem:     x86.Memory{ base: gpr((w >> 5) & 31, 64, true), address_width: 64 }
			read:    true
			write:   true
			visible: true
		}]
	return true
}
