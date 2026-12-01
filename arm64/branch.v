// SPDX-License-Identifier: MIT
module arm64

import x86

fn (mut d Decoded) target(offset i64, flow x86.Flow) {
	d.target = pc_offset(d.address, offset)
	d.has_target = true
	d.flow = flow
	d.operands << x86.Operand{ kind: .imm, width: 64, immediate: d.target, is_relative: true, read: true, visible: true }
}

fn (mut d Decoded) branch() bool {
	w := d.word
	if w & 0x7c000000 == 0x14000000 {
		d.mnemonic = if w >> 31 != 0 { 'bl' } else { 'b' }
		d.target(signed_offset(w & 0x3ffffff, 26) * 4, if w >> 31 != 0 {
			x86.Flow.call
		} else {
			x86.Flow.jump
		})
		return true
	}
	if w & 0xff000010 == 0x54000000 {
		d.condition = int(w & 15)
		d.mnemonic = 'b.${condition_name(d.condition)}'
		d.reads_flags = d.condition < 14
		d.target(signed_offset((w >> 5) & 0x7ffff, 19) * 4, .conditional_jump)
		return true
	}
	if w & 0x7e000000 == 0x34000000 {
		d.mnemonic = if w & 0x01000000 != 0 { 'cbnz' } else { 'cbz' }
		d.operands << reg_operand(gpr(w & 31, if w >> 31 != 0 { 64 } else { 32 }, false), true, false)
		d.target(signed_offset((w >> 5) & 0x7ffff, 19) * 4, .conditional_jump)
		return true
	}
	if w & 0x7e000000 == 0x36000000 {
		bit := ((w >> 26) & 32) | ((w >> 19) & 31)
		d.mnemonic = if w & 0x01000000 != 0 { 'tbnz' } else { 'tbz' }
		d.operands << reg_operand(gpr(w & 31, if bit >= 32 { 64 } else { 32 }, false), true, false)
		d.operands << imm_operand(bit, 6)
		d.target(signed_offset((w >> 5) & 0x3fff, 14) * 4, .conditional_jump)
		return true
	}
	if w & 0xfffffc1f in [u32(0xd61f0000), 0xd63f0000, 0xd65f0000] {
		opcode := w & 0xfffffc1f
		d.mnemonic = match opcode {
			0xd61f0000 { 'br' }
			0xd63f0000 { 'blr' }
			else { 'ret' }
		}
		d.flow = match d.mnemonic {
			'br' { .indirect_jump }
			'blr' { .indirect_call }
			else { .ret }
		}
		d.operands << reg_operand(gpr((w >> 5) & 31, 64, false), true, false)
		return true
	}
	if w & 0xffe0001f in [u32(0xd4200000), 0xd4400000] || w & 0xffff0000 == 0 {
		d.mnemonic = if w & 0xffff0000 == 0 {
			'udf'
		} else if w & 0xffe0001f == 0xd4200000 {
			'brk'
		} else {
			'hlt'
		}
		d.flow = .trap
		d.operands << imm_operand(if d.mnemonic == 'udf' {
			u64(w & 0xffff)
		} else {
			u64((w >> 5) & 0xffff)
		}, 16)
		return true
	}
	if w & 0xffe0001f in [u32(0xd4000001), 0xd4000002, 0xd4000003] {
		opcode := w & 31
		d.mnemonic = match opcode {
			1 { 'svc' }
			2 { 'hvc' }
			else { 'smc' }
		}
		d.unknown = true
		d.operands << imm_operand((w >> 5) & 0xffff, 16)
		return true
	}
	if w == 0xd503201f {
		d.mnemonic = 'nop'
		return true
	}
	if w == 0xd503203f {
		d.mnemonic = 'yield'
		return true
	}
	if w & 0xfffffc1f == 0xd503241f {
		d.mnemonic = 'bti'
		return true
	}
	// Architectural synchronization is retained as an ordered intrinsic.
	if w & 0xfffff09f == 0xd503309f {
		opcode := (w >> 5) & 7
		d.mnemonic = match opcode {
			4 { 'dsb' }
			5 { 'dmb' }
			6 { 'isb' }
			else { 'system' }
		}
		d.unknown = opcode !in [u32(4), 5, 6]
		d.operands << imm_operand((w >> 8) & 15, 4)
		return true
	}
	if w & 0xfff00000 in [u32(0xd5300000), 0xd5100000] {
		system := (w >> 5) & 0xffff
		if system == 0xda10 {
			reading := w & 0x00200000 != 0
			d.mnemonic = if reading { 'mrs' } else { 'msr' }
			d.reads_flags = reading
			d.sets_flags = !reading
			d.operands = if reading {
				[reg_operand(gpr(w & 31, 64, false), false, true), imm_operand(system, 16)]
			} else {
				[imm_operand(system, 16), reg_operand(gpr(w & 31, 64, false), true, false)]
			}
			return true
		}
	}
	return false
}
