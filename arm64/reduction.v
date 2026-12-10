// SPDX-License-Identifier: MIT
module arm64

fn (mut d Decoded) vector_reduction() bool {
	w := d.word
	q := w & 0x40000000 != 0
	unsigned := w & 0x20000000 != 0
	size := int((w >> 22) & 3)
	if size == 3 || (size == 2 && !q) { return false }
	element := 8 << size
	opcode := w & 0x9f3ffc00
	name := match opcode {
		0x0e31b800 {
			if unsigned { '' } else { 'addv' }
		}
		0x0e303800 {
			if unsigned { 'uaddlv' } else { 'saddlv' }
		}
		0x0e30a800 {
			if unsigned { 'umaxv' } else { 'smaxv' }
		}
		0x0e31a800 {
			if unsigned { 'uminv' } else { 'sminv' }
		}
		else { '' }
	}
	if name == '' { return false }
	d.mnemonic = name
	dst_bits := if name.ends_with('lv') { element * 2 } else { element }
	d.operands = [reg_operand(vector_reg(w & 31, dst_bits), false, true),
		reg_operand(vector_reg((w >> 5) & 31, if q { 128 } else { 64 }), true, false)]
	return true
}
