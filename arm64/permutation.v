// SPDX-License-Identifier: MIT
module arm64

fn (mut d Decoded) vector_permutation(bits int) bool {
	w := d.word
	size := int((w >> 22) & 3)
	if w & 0xbf208c00 == 0x0e000800 {
		if size == 3 && bits == 64 { return false }
		opcode := (w >> 12) & 7
		name := match opcode {
			1 { 'uzp1' }
			2 { 'trn1' }
			3 { 'zip1' }
			5 { 'uzp2' }
			6 { 'trn2' }
			7 { 'zip2' }
			else { '' }
		}
		if name.len == 0 { return false }
		d.vector_three(name, bits, false)
		return true
	}
	if w & 0x9f3ffc00 == 0x0e200800 {
		small := w & 0x20000000 != 0
		if size >= if small { 2 } else { 3 } { return false }
		d.mnemonic = if small { 'rev32' } else { 'rev64' }
		d.operands = [reg_operand(vector_reg(w & 31, bits), false, true),
			reg_operand(vector_reg((w >> 5) & 31, bits), true, false)]
		return true
	}
	if w & 0xbffffc00 in [u32(0x0e201800), 0x0e205800] {
		d.mnemonic = if w & 0x4000 != 0 { 'cnt' } else { 'rev16' }
		d.operands = [reg_operand(vector_reg(w & 31, bits), false, true),
			reg_operand(vector_reg((w >> 5) & 31, bits), true, false)]
		return true
	}
	if w & 0xbfe08c00 == 0x0e000000 {
		length := int((w >> 13) & 3) + 1
		d.mnemonic = if w & 0x1000 != 0 { 'tbx' } else { 'tbl' }
		d.operands << reg_operand(vector_reg(w & 31, bits), d.mnemonic == 'tbx', true)
		for i in 0 .. length {
			d.operands << reg_operand(vector_reg(((w >> 5) + u32(i)) & 31, 128), true, false)
		}
		d.operands << reg_operand(vector_reg((w >> 16) & 31, bits), true, false)
		return true
	}
	return false
}
