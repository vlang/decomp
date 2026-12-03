// SPDX-License-Identifier: MIT
// A64 pointer authentication encodings (Arm DDI 0602). Implicit operands are
// retained for dependency tracking, but are not printed as assembly operands.
module arm64

import x86

fn pauth_hidden_register(reg x86.Register, write bool) x86.Operand {
	return x86.Operand{ kind: .reg, reg: reg, width: 64, read: true, write: write }
}

fn pauth_zero() x86.Operand {
	return x86.Operand{ kind: .imm, width: 64, read: true }
}

fn (mut d Decoded) pauth() bool {
	w := d.word
	hint := match w {
		0xd503211f { 'pacia1716' }
		0xd503215f { 'pacib1716' }
		0xd503219f { 'autia1716' }
		0xd50321df { 'autib1716' }
		0xd503231f { 'paciaz' }
		0xd503235f { 'pacibz' }
		0xd503239f { 'autiaz' }
		0xd50323df { 'autibz' }
		0xd503233f { 'paciasp' }
		0xd503237f { 'pacibsp' }
		0xd50323bf { 'autiasp' }
		0xd50323ff { 'autibsp' }
		0xd50320ff { 'xpaclri' }
		else { '' }
	}
	if hint.len > 0 {
		d.mnemonic = hint.clone()
		dst := if hint.ends_with('1716') { x86.Register.x17 } else { x86.Register.x30 }
		d.operands << pauth_hidden_register(dst, true)
		if hint != 'xpaclri' {
			d.operands << if hint.ends_with('sp') {
				pauth_hidden_register(.arm_sp, false)
			} else if hint.ends_with('1716') {
				pauth_hidden_register(.x16, false)
			} else {
				pauth_zero()
			}
		}
		return true
	}
	if w & 0xffff0000 == 0xdac10000 {
		op := int((w >> 10) & 63)
		if op > 17 || (op >= 8 && (w >> 5) & 31 != 31) { return false }
		names := ['pacia', 'pacib', 'pacda', 'pacdb', 'autia', 'autib', 'autda', 'autdb', 'paciza',
			'pacizb', 'pacdza', 'pacdzb', 'autiza', 'autizb', 'autdza', 'autdzb', 'xpaci', 'xpacd']
		d.mnemonic = names[op].clone()
		d.operands << reg_operand(gpr(w & 31, 64, false), true, true)
		if op < 8 {
			d.operands << reg_operand(gpr((w >> 5) & 31, 64, true), true, false)
		} else if op < 16 {
			d.operands << pauth_zero()
		}
		return true
	}
	if w & 0xffe0fc00 == 0x9ac03000 {
		d.mnemonic = 'pacga'
		d.operands = [reg_operand(gpr(w & 31, 64, false), false, true),
			reg_operand(gpr((w >> 5) & 31, 64, false), true, false),
			reg_operand(gpr((w >> 16) & 31, 64, true), true, false)]
		return true
	}
	if w in [u32(0xd65f0bff), 0xd65f0fff] {
		d.mnemonic = if w == 0xd65f0bff { 'retaa' } else { 'retab' }
		d.flow = .ret
		d.operands = [pauth_hidden_register(.x30, false), pauth_hidden_register(.arm_sp, false)]
		return true
	}
	register_form := w & 0xfffff800 in [u32(0xd71f0800), 0xd73f0800]
	zero_form := w & 0xfffff81f in [u32(0xd61f081f), 0xd63f081f]
	if register_form || zero_form {
		link := w & 0x00200000 != 0
		key_b := w & 0x400 != 0
		d.mnemonic = '${if link { 'blr' } else { 'br' }}a${if key_b { 'b' } else { 'a' }}${if zero_form {
			'z'
		} else {
			''
		}}'
		d.flow = if link { .indirect_call } else { .indirect_jump }
		d.operands << reg_operand(gpr((w >> 5) & 31, 64, false), true, false)
		d.operands << if zero_form {
			pauth_zero()
		} else {
			reg_operand(gpr(w & 31, 64, true), true, false)
		}
		return true
	}
	return false
}
