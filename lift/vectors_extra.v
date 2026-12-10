// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Remaining fd-x86/src/sem_vec.rs families, lowered to exact scalar lane IR.
module lift

import ir
import x86

fn lift_vector_extra(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.encoding !in [.legacy, .vex] || ins.locked || ins.rep || ins.repne { return false }
	name := if ins.encoding == .vex && ins.mnemonic.starts_with('v') {
		ins.mnemonic[1..]
	} else {
		ins.mnemonic.clone()
	}
	if name in ['stmxcsr', 'ldmxcsr', 'rdfsbase', 'rdgsbase', 'wrfsbase', 'wrgsbase'] {
		return extra_control(mut f, block, ins, &name)
	}
	if ins.visible_count < 2 { return false }
	if name in ['lddqu', 'movntps', 'movntpd', 'movntdq', 'movntdqa', 'movnti', 'movlps', 'movlpd',
		'movhps', 'movhpd', 'movlhps', 'movhlps', 'movmskps', 'movmskpd', 'pmovmskb', 'movddup',
		'movsldup', 'movshdup'] {
		return extra_move(mut f, block, ins, &name)
	}
	if name in ['haddps', 'haddpd', 'hsubps', 'hsubpd', 'addsubps', 'addsubpd', 'roundps', 'roundpd',
		'roundss', 'roundsd', 'cmpps', 'cmppd', 'cmpss', 'cmpsd'] {
		return extra_float(mut f, block, ins, &name)
	}
	if name.starts_with('fm') || name.starts_with('fnm') {
		return extra_fma(mut f, block, ins, &name)
	}
	if name in ['permilps', 'permilpd', 'permq', 'permpd', 'shufps', 'shufpd', 'palignr', 'pslldq',
		'psrldq', 'insertps', 'blendps', 'blendpd', 'pblendd', 'pblendw', 'blendvps', 'blendvpd',
		'pblendvb', 'broadcastss', 'broadcastsd', 'pbroadcastb', 'pbroadcastw', 'pbroadcastd',
		'pbroadcastq', 'broadcastf128', 'broadcasti128', 'insertf128', 'inserti128', 'extractf128',
		'extracti128', 'perm2f128', 'perm2i128'] {
		return extra_shuffle(mut f, block, ins, &name)
	}
	if name in ['paddsb', 'paddsw', 'paddusb', 'paddusw', 'psubsb', 'psubsw', 'psubusb', 'psubusw',
		'pmulhw', 'pmulhuw', 'psllvd', 'psllvq', 'psrlvd', 'psrlvq', 'psravd', 'pabsb', 'pabsw',
		'pabsd', 'psignb', 'psignw', 'psignd', 'pmuludq', 'pmuldq', 'pmaddwd', 'pmaddubsw', 'pmulhrsw',
		'psadbw', 'phaddw', 'phaddd', 'phaddsw', 'phsubw', 'phsubd', 'phsubsw', 'psllw', 'pslld',
		'psllq', 'psrlw', 'psrld', 'psrlq', 'psraw', 'psrad', 'packsswb', 'packssdw', 'packuswb',
		'packusdw', 'pmovsxbw', 'pmovsxbd', 'pmovsxbq', 'pmovsxwd', 'pmovsxwq', 'pmovsxdq', 'pmovzxbw',
		'pmovzxbd', 'pmovzxbq', 'pmovzxwd', 'pmovzxwq', 'pmovzxdq', 'pextrb', 'pextrw', 'pextrd',
		'pextrq', 'extractps', 'pinsrb', 'pinsrw', 'pinsrd', 'pinsrq', 'ptest', 'testps', 'testpd'] {
		return extra_integer(mut f, block, ins, &name)
	}
	return false
}

fn extra_bits(ins &x86.Instruction) int {
	if ins.visible_count == 0 || ins.operands[0].kind != .reg || vector_number(ins.operands[0].reg) < 0 {
		return 0
	}
	bits := ins.operands[0].reg.width()
	return if bits in [128, 256] || (bits == 512 && ins.encoding == .evex) { bits } else { 0 }
}

fn extra_binary_shape(ins &x86.Instruction, trailing int) bool {
	bits := extra_bits(ins)
	first, second := vector_sources(ins)
	return bits != 0 && ins.visible_count == second + 1 + trailing && vector_operand(&ins.operands[first], bits) && vector_operand(&ins.operands[second], bits)
}

fn extra_immediate(ins &x86.Instruction) bool {
	return ins.visible_count > 0 && ins.operands[ins.visible_count - 1].kind == .imm
}

fn extra_write(mut f ir.Function, block int, ins &x86.Instruction, values &[]int, element_bits int) {
	lanes := join_vector_elements(mut f, block, values, element_bits, ins.address)
	write_vector(mut f, block, &ins.operands[0], &lanes, extra_bits(ins), ins.encoding != .legacy, ins.address)
}

// Small memory operands must read exactly their encoded width: a PMOVSXBW m64
// must not fault on a speculative 128-bit load across a mapped-page boundary.
fn extra_read_low(mut f ir.Function, block int, operand &x86.Operand, bits int, address u64) []int {
	if bits < 64 {
		value := read_vector_scalar(mut f, block, operand, bits, address)
		return [fit(mut f, block, value, 64, false, address)]
	}
	return read_vector(mut f, block, operand, bits, address)
}

fn extra_clamp(mut f ir.Function, block int, value int, to_bits int, signed bool, address u64) int {
	bits := f.insts[value].bits
	low := if signed { u64(-i64(u64(1) << (to_bits - 1))) } else { u64(0) }
	high := if signed { (u64(1) << (to_bits - 1)) - 1 } else { (u64(1) << to_bits) - 1 }
	above := binary(mut f, block, .smax, value, constant(mut f, block, low, bits, address), bits, address)
	below := binary(mut f, block, .smin, above, constant(mut f, block, high, bits, address), bits, address)
	return fit(mut f, block, below, to_bits, false, address)
}

fn extra_saturate(mut f ir.Function, block int, a int, b int, bits int, signed bool, subtract bool, address u64) int {
	wide := bits * 2
	x := fit(mut f, block, a, wide, signed, address)
	y := fit(mut f, block, b, wide, signed, address)
	value := binary(mut f, block, if subtract { ir.Op.sub } else { ir.Op.add }, x, y, wide, address)
	return extra_clamp(mut f, block, value, bits, signed, address)
}

fn extra_element_bits(name &string) int {
	return if name.ends_with('b') {
		8
	} else if name.ends_with('w') {
		16
	} else if name.ends_with('q') {
		64
	} else {
		32
	}
}
