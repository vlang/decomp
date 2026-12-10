// SPDX-License-Identifier: MIT
module arm64

import x86

fn hidden_register(reg x86.Register, write bool) x86.Operand {
	return x86.Operand{ kind: .reg, reg: reg, width: 64, read: true, write: write }
}

fn (mut d Decoded) pointer_authentication() bool {
	w := d.word
	if w in [u32(0xd65f0bff), 0xd65f0fff] {
		d.mnemonic = if w & 0x400 == 0 { 'retaa' } else { 'retab' }
		d.flow = .ret
		d.operands = [hidden_register(.x30, false), hidden_register(.arm_sp, false)]
		return true
	}
	branch := w & 0xffdff800
	zero := w & 0x01000000 == 0
	if branch == 0xd71f0800 || (branch == 0xd61f0800 && w & 31 == 31) {
		link := w & 0x00200000 != 0
		d.flow = if link { .indirect_call } else { .indirect_jump }
		d.mnemonic = (if link { 'blr' } else { 'br' }) + (if w & 0x400 == 0 { 'aa' } else { 'ab' })
		d.operands = [reg_operand(gpr((w >> 5) & 31, 64, false), true, false)]
		if zero {
			d.mnemonic += 'z'
			d.operands << hidden_register(.xzr, false)
		} else {
			d.operands << reg_operand(gpr(w & 31, 64, true), true, false)
		}
		return true
	}
	if w & 0xffff8000 == 0xdac10000 {
		op := int((w >> 10) & 31)
		if op >= 18 || (op >= 8 && (w >> 5) & 31 != 31) { return false }
		d.mnemonic = ['pacia', 'pacib', 'pacda', 'pacdb', 'autia', 'autib', 'autda', 'autdb', 'paciza',
			'pacizb', 'pacdza', 'pacdzb', 'autiza', 'autizb', 'autdza', 'autdzb', 'xpaci', 'xpacd'][op]
		d.operands = [reg_operand(gpr(w & 31, 64, false), true, true)]
		if op < 8 {
			d.operands << reg_operand(gpr((w >> 5) & 31, 64, true), true, false)
		} else if op < 16 {
			d.operands << hidden_register(.xzr, false)
		}
		return true
	}
	if w == 0xd50320ff {
		d.mnemonic = 'xpaclri'
		d.operands = [hidden_register(.x30, true)]
		return true
	}
	if w & 0xffffff1f == 0xd503231f {
		op := int((w >> 5) & 7)
		d.mnemonic = ['paciaz', 'paciasp', 'pacibz', 'pacibsp', 'autiaz', 'autiasp', 'autibz',
			'autibsp'][op]
		d.operands = [hidden_register(.x30, true),
			hidden_register(if op & 1 != 0 { .arm_sp } else { .xzr }, false)]
		return true
	}
	if w & 0xffffff3f == 0xd503211f {
		d.mnemonic = ['pacia1716', 'pacib1716', 'autia1716', 'autib1716'][(w >> 6) & 3]
		d.operands = [hidden_register(.x17, true), hidden_register(.x16, false)]
		return true
	}
	return false
}
