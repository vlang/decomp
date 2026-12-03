// SPDX-License-Identifier: MIT
module arm64

import math
import x86

fn element_letter(bits int) string {
	return match bits {
		8 { 'b' }
		16 { 'h' }
		32 { 's' }
		else { 'd' }
	}
}

fn arranged_register(reg x86.Register, bits int, element int) string {
	return 'v${(reg.root() - x86.arm_v0) / 2}.${bits / element}${element_letter(element)}'
}

fn indexed_register(reg x86.Register, element int, index u64) string {
	return 'v${(reg.root() - x86.arm_v0) / 2}.${element_letter(element)}[${index}]'
}

fn copy_element_width(word u32) int {
	imm5 := (word >> 16) & 31
	for bit in 0 .. 4 { if imm5 & (u32(1) << bit) != 0 { return 8 << bit } }
	return 8
}

fn floating_immediate(value u64, bits int) string {
	if bits == 32 { return '#${math.f32_from_bits(u32(value))}' }
	return '#${math.f64_from_bits(value)}'
}

fn display_operands(d &Decoded) []string {
	mut parts := []string{}
	if d.mnemonic == 'dup' && d.word & 0xffe0fc00 == 0x5e000400 {
		return [register_text(d.operands[0].reg),
			indexed_register(d.operands[1].reg, d.operands[0].width, d.operands[2].immediate)]
	}
	if d.mnemonic in ['mrs', 'msr'] {
		for op in d.operands {
			parts << if op.kind == .imm && op.immediate == 0xda10 {
				'nzcv'
			} else {
				operand_text(&op)
			}
		}
		return parts
	}
	if d.word & 0x1e000000 != 0x0e000000 || d.operands.len == 0 || d.unknown {
		for op in d.operands {
			if op.visible {
				parts << if d.mnemonic == 'fmov' && op.kind == .imm {
					floating_immediate(op.immediate, op.width)
				} else {
					operand_text(&op)
				}
			}
		}
		return parts
	}
	bits := if d.word & 0x40000000 != 0 { 128 } else { 64 }
	if d.mnemonic == 'addv' {
		return [register_text(d.operands[0].reg),
			arranged_register(d.operands[1].reg, bits, d.operands[0].width)]
	}
	if d.mnemonic in ['sshll', 'sshll2', 'ushll', 'ushll2'] {
		immh := (d.word >> 19) & 15
		mut element := 8
		for bit in 0 .. 3 { if immh & (u32(1) << bit) != 0 { element = 8 << bit } }
		return [arranged_register(d.operands[0].reg, 128, 2 * element),
			arranged_register(d.operands[1].reg, bits, element), operand_text(&d.operands[2])]
	}
	if d.mnemonic in ['tbl', 'tbx'] {
		parts << arranged_register(d.operands[0].reg, bits, 8)
		mut tables := []string{}
		for i in 1 .. d.operands.len - 1 { tables << arranged_register(d.operands[i].reg, 128, 8) }
		parts << '{ ${tables.join(', ')} }'
		parts << arranged_register(d.operands.last().reg, bits, 8)
		return parts
	}
	if d.mnemonic in ['dup', 'umov', 'smov', 'ins'] {
		element := copy_element_width(d.word)
		if d.mnemonic == 'dup' {
			parts << arranged_register(d.operands[0].reg, bits, element)
			parts << if d.operands.len > 2 {
				indexed_register(d.operands[1].reg, element, d.operands[2].immediate)
			} else {
				register_text(d.operands[1].reg)
			}
		} else if d.mnemonic in ['umov', 'smov'] {
			parts << register_text(d.operands[0].reg)
			parts << indexed_register(d.operands[1].reg, element, d.operands[2].immediate)
		} else {
			parts << indexed_register(d.operands[0].reg, element, d.operands[2].immediate)
			parts << if d.operands.len == 4 {
				indexed_register(d.operands[1].reg, element, d.operands[3].immediate)
			} else {
				register_text(d.operands[1].reg)
			}
		}
		return parts
	}
	if d.word & 0x9ff80c00 == 0x0f000400 && d.operands.len == 2 {
		cmode := (d.word >> 12) & 15
		op := d.word & 0x20000000 != 0
		element := if cmode < 8 || cmode in [u32(12), 13] {
			32
		} else if cmode < 12 {
			16
		} else if cmode == 14 {
			if op { 64 } else { 8 }
		} else {
			if op { 64 } else { 32 }
		}
		parts << arranged_register(d.operands[0].reg, bits, element)
		imm := ((d.word >> 16) & 7) << 5 | ((d.word >> 5) & 31)
		if cmode == 15 {
			parts << floating_immediate(d.operands[1].immediate, element)
		} else if cmode == 14 && op {
			parts << '#0x${d.operands[1].immediate:x}'
		} else {
			parts << '#0x${imm:x}'
			shift := if cmode < 8 {
				int(cmode >> 1) * 8
			} else if cmode < 12 {
				int((cmode >> 1) & 1) * 8
			} else if cmode == 12 {
				8
			} else if cmode == 13 {
				16
			} else {
				0
			}
			if shift != 0 {
				parts << '${if cmode in [u32(12), 13] { 'msl' } else { 'lsl' }} #${shift}'
			}
		}
		return parts
	}
	mut element := 8 << int((d.word >> 22) & 3)
	if d.mnemonic in ['and', 'orr', 'eor', 'eor3', 'bic', 'orn', 'not', 'bsl', 'bit', 'bif', 'ext'] {
		element = 8
	}
	if d.mnemonic.starts_with('f') { element = if d.word & 0x00400000 != 0 { 64 } else { 32 } }
	if d.mnemonic in ['shl', 'sshr', 'ushr', 'sli', 'sri'] {
		immh := (d.word >> 19) & 15
		for bit in 0 .. 4 { if immh & (u32(1) << bit) != 0 { element = 8 << bit } }
	}
	for op in d.operands {
		if op.visible {
			parts << if op.kind == .reg && op.reg.root() >= x86.arm_v0 {
				arranged_register(op.reg, bits, element)
			} else {
				operand_text(&op)
			}
		}
	}
	return parts
}
