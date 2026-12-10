// Copyright (c) 2026 The V decomp contributors. SPDX-License-Identifier: MIT
// A64 decoder. Encodings follow Arm DDI 0602; all inputs are little endian.
module arm64

import x86

struct Decoded {
mut:
	word        u32
	address     u64
	mnemonic    string
	operands    []x86.Operand
	flow        x86.Flow
	target      u64
	has_target  bool
	condition   int = -1
	sets_flags  bool
	reads_flags bool
	unknown     bool
}

// decode borrows its input and returns an independently owned instruction.
pub fn decode(bytes &[]u8, address u64) !x86.Instruction {
	if address & 3 != 0 { return error('unaligned AArch64 instruction at 0x${address:x}') }
	if bytes.len < 4 { return error('truncated AArch64 instruction at 0x${address:x}') }
	word := u32(bytes[0]) | u32(bytes[1]) << 8 | u32(bytes[2]) << 16 | u32(bytes[3]) << 24
	return decode_word(word, address)
}

// decode_word is useful for tooling that already stores A64 instructions as words.
pub fn decode_word(word u32, address u64) !x86.Instruction {
	if address & 3 != 0 { return error('unaligned AArch64 instruction at 0x${address:x}') }
	mut d := Decoded{ word: word, address: address }
	if !d.pointer_authentication() && !d.branch() && !d.integer() && !d.atomic() && !d.memory() && !d.floating() && !d.vector_reduction() && !d.vector() {
		d.mnemonic = 'unknown'
		d.unknown = true
		// Unsupported branch-register and exception-return encodings cannot fall
		// through: retain an explicit unresolved control transfer.
		if word & 0xfe000000 == 0xd6000000 { d.flow = .stop }
	}
	return d.finish()
}

fn gpr(number u32, bits int, stack bool) x86.Register {
	if number == 31 {
		if stack { return if bits == 64 { x86.Register.arm_sp } else { x86.Register.wsp } }
		return if bits == 64 { x86.Register.xzr } else { x86.Register.wzr }
	}
	start := if bits == 64 { int(x86.Register.x0) } else { int(x86.Register.w0) }
	return unsafe { x86.Register(start + int(number)) }
}

fn vector_reg(number u32, bits int) x86.Register {
	start := match bits {
		8 { int(x86.Register.b0) }
		16 { int(x86.Register.h0) }
		32 { int(x86.Register.s0) }
		64 { int(x86.Register.d0) }
		else { int(x86.Register.q0) }
	}
	return unsafe { x86.Register(start + int(number)) }
}

fn reg_operand(reg x86.Register, read bool, write bool) x86.Operand {
	return x86.Operand{ kind: .reg, reg: reg, width: reg.width(), read: read, write: write, visible: true }
}

fn imm_operand(value u64, bits int) x86.Operand {
	return x86.Operand{ kind: .imm, immediate: value, width: bits, read: true, visible: true }
}

fn signed_offset(value u32, width int) i64 {
	shift := 64 - width
	return i64(u64(value) << shift) >> shift
}

fn pc_offset(pc u64, offset i64) u64 {
	return pc + u64(offset)
}

fn (mut d Decoded) three(name string, bits int) {
	d.mnemonic = name
	d.operands = [reg_operand(gpr(d.word & 31, bits, false), false, true),
		reg_operand(gpr((d.word >> 5) & 31, bits, false), true, false),
		reg_operand(gpr((d.word >> 16) & 31, bits, false), true, false)]
}

fn (d &Decoded) finish() x86.Instruction {
	mut reads := x86.RegSet{}
	mut writes := x86.RegSet{}
	mut reads_memory := false
	mut writes_memory := false
	mut visible_count := 0
	for op in d.operands {
		if op.visible { visible_count++ }
		if op.kind == .reg {
			if op.read { reads.add_register(op.reg) }
			if op.write {
				writes.add_register(op.reg)
				// Scalar FP and 64-bit SIMD writes zero every higher vector bit.
				if int(op.reg) >= int(x86.Register.b0) && int(op.reg) <= int(x86.Register.q31) {
					writes.insert(op.reg.root() + 1)
				}
			}
		}
		if op.kind == .memory {
			reads.add_register(op.mem.base)
			reads.add_register(op.mem.index)
			if op.mem.writeback { writes.add_register(op.mem.base) }
			reads_memory = reads_memory || op.read
			writes_memory = writes_memory || op.write
		}
	}
	if d.reads_flags {
		for root in x86.arm_n .. x86.arm_v + 1 { reads.insert(root) }
	}
	if d.sets_flags {
		for root in x86.arm_n .. x86.arm_v + 1 { writes.insert(root) }
	}
	if d.flow in [.call, .indirect_call] { writes.insert(x86.arm_x0 + 30) }
	if d.unknown {
		for root in x86.arm_x0 .. x86.arm_fpsr + 1 {
			reads.insert(root)
			writes.insert(root)
		}
		reads_memory = true
		writes_memory = true
	}
	mut parts := display_operands(d)
	if d.condition >= 0 && d.flow != .conditional_jump { parts << condition_name(d.condition) }
	text := if d.mnemonic == 'unknown' {
		'unknown 0x${d.word:08x}'
	} else if parts.len == 0 {
		d.mnemonic.clone()
	} else {
		'${d.mnemonic} ${parts.join(', ')}'
	}
	return x86.Instruction{
		is_arm64:      true
		arm_unknown:   d.unknown
		word:          d.word
		arm_condition: d.condition
		sets_flags:    d.sets_flags
		address:       d.address
		length:        4
		mnemonic:      d.mnemonic.clone()
		text:          text
		operands:      d.operands.clone()
		visible_count: visible_count
		flow:          d.flow
		target:        d.target
		has_target:    d.has_target
		read_regs:     reads
		write_regs:    writes
		reads_memory:  reads_memory
		writes_memory: writes_memory
		operand_width: if d.operands.len > 0 { d.operands[0].width } else { 0 }
		address_width: 64
	}
}

pub fn condition_name(condition int) string {
	return ['eq', 'ne', 'cs', 'cc', 'mi', 'pl', 'vs', 'vc', 'hi', 'ls', 'ge', 'lt', 'gt', 'le',
		'al', 'nv'][condition & 15]
}

fn register_text(reg x86.Register) string {
	return if reg == .arm_sp { 'sp' } else { reg.str() }
}

fn operand_text(op &x86.Operand) string {
	mut text := match op.kind {
		.reg { register_text(op.reg) }
		.imm {
			if op.is_relative { '0x${op.immediate:x}' } else { '#0x${op.immediate:x}' }
		}
		.memory {
			if op.mem.has_absolute {
				'0x${op.mem.absolute:x}'
			} else {
				mut body := register_text(op.mem.base)
				if op.mem.index != .none {
					body += ', ${register_text(op.mem.index)}'
					if op.mem.index_extend != .none { body += ', ${op.mem.index_extend}' }
					if op.mem.index_shift != 0 {
						body += if op.mem.index_extend == .none {
							', lsl #${op.mem.index_shift}'
						} else {
							' #${op.mem.index_shift}'
						}
					}
				} else if op.mem.displacement != 0 && !op.mem.post_index {
					body += ', #${op.mem.displacement}'
				}
				if op.mem.post_index {
					'[${body}], #${op.mem.displacement}'
				} else if op.mem.writeback {
					'[${body}]!'
				} else {
					'[${body}]'
				}
			}
		}
		else { '?' }
	}
	if op.extend != .none { text += ', ${op.extend}' }
	if op.shift_kind != .none && op.shift != 0 {
		text += ', ${op.shift_kind} #${op.shift}'
	} else if op.extend != .none && op.shift != 0 {
		text += ' #${op.shift}'
	}
	return text
}
