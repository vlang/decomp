// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn extra_shuffle(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	if name.starts_with('broadcast') || name.starts_with('pbroadcast') {
		return extra_broadcast(mut f, block, ins, name)
	}
	if name.ends_with('128') { return extra_cross_half(mut f, block, ins, name) }
	if *name in ['blendvps', 'blendvpd', 'pblendvb'] {
		return extra_blend_variable(mut f, block, ins, name)
	}
	if *name == 'insertps' { return extra_insertps(mut f, block, ins) }
	bits := extra_bits(ins)
	if bits == 0 || !extra_immediate(ins) { return false }
	vex := ins.encoding == .vex
	if name.starts_with('perm') && !vex { return false }
	if *name in ['permq', 'permpd'] && bits != 256 { return false }
	unary_form := name.starts_with('permil') || *name in ['permq', 'permpd']
	byte_shift := *name in ['pslldq', 'psrldq']
	first, second := vector_sources(ins)
	a_index := if unary_form { 1 } else { first }
	if unary_form {
		if ins.visible_count != 3 || !vector_operand(&ins.operands[1], bits) { return false }
	} else if byte_shift {
		if ins.visible_count != first + 2 || !vector_operand(&ins.operands[first], bits) {
			return false
		}
	} else if !extra_binary_shape(ins, 1) {
		return false
	}
	element_bits := if *name in ['palignr', 'pslldq', 'psrldq'] {
		8
	} else if *name == 'pblendw' {
		16
	} else if *name in ['permilpd', 'permq', 'permpd', 'shufpd', 'blendpd'] {
		64
	} else {
		32
	}
	address := ins.address
	control := int(ins.operands[ins.visible_count - 1].immediate & 255)
	a := read_vector(mut f, block, &ins.operands[a_index], bits, address)
	b := if unary_form || byte_shift {
		[]int{}
	} else {
		read_vector(mut f, block, &ins.operands[second], bits, address)
	}
	mut values := []int{cap: bits / element_bits}
	per_half := 128 / element_bits
	for i in 0 .. bits / element_bits {
		base := i / per_half * per_half
		k := i % per_half
		mut from := i
		mut choose_b := false
		mut zero := false
		match *name {
			'permilps' { from = base + ((control >> (2 * k)) & 3) }
			'permilpd' { from = base + ((control >> i) & 1) }
			'permq', 'permpd' { from = (control >> (2 * i)) & 3 }
			'shufps' {
				from = base + ((control >> (2 * k)) & 3)
				choose_b = k >= 2
			}
			'shufpd' {
				from = base + ((control >> i) & 1)
				choose_b = k == 1
			}
			'palignr' {
				pick := k + control
				zero = pick >= 32
				choose_b = pick < 16
				from = base + if pick < 16 { pick } else { pick - 16 }
			}
			'pslldq' {
				zero = k < control
				from = i - control
			}
			'psrldq' {
				zero = k + control >= 16
				from = i + control
			}
			'pblendw' { choose_b = (control >> k) & 1 != 0 }
			else { choose_b = (control >> i) & 1 != 0 }
		}
		values << if zero {
			constant(mut f, block, 0, element_bits, address)
		} else if choose_b {
			vector_element(mut f, block, &b, from, element_bits, address)
		} else {
			vector_element(mut f, block, &a, from, element_bits, address)
		}
	}
	extra_write(mut f, block, ins, &values, element_bits)
	return true
}

fn extra_blend_variable(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	vex := ins.encoding == .vex
	bits := extra_bits(ins)
	if !extra_binary_shape(ins, if vex { 1 } else { 0 }) { return false }
	if !vex && bits != 128 { return false }
	mask_operand := if vex {
		ins.operands[3]
	} else {
		x86.Operand{ kind: .reg, reg: .xmm0, width: 128 }
	}
	if !vector_operand(&mask_operand, bits) { return false }
	first, second := vector_sources(ins)
	address := ins.address
	element_bits := if *name == 'pblendvb' {
		8
	} else if *name == 'blendvps' {
		32
	} else {
		64
	}
	a := read_vector(mut f, block, &ins.operands[first], bits, address)
	b := read_vector(mut f, block, &ins.operands[second], bits, address)
	mask := read_vector(mut f, block, &mask_operand, bits, address)
	mut values := []int{cap: bits / element_bits}
	for i in 0 .. bits / element_bits {
		x := vector_element(mut f, block, &a, i, element_bits, address)
		y := vector_element(mut f, block, &b, i, element_bits, address)
		m := vector_element(mut f, block, &mask, i, element_bits, address)
		sign := f.append(block, ir.Inst{ op: .extract, a: m, bits: 1, imm: u64(element_bits - 1), address: address })
		values << select_value(mut f, block, sign, y, x, element_bits, address)
	}
	extra_write(mut f, block, ins, &values, element_bits)
	return true
}

fn extra_insertps(mut f ir.Function, block int, ins &x86.Instruction) bool {
	first, second := vector_sources(ins)
	if extra_bits(ins) != 128 || ins.visible_count != second + 2 || !extra_immediate(ins) || !vector_operand(&ins.operands[first], 128) {
		return false
	}
	src := &ins.operands[second]
	if !vector_operand(src, if src.kind == .memory { 32 } else { 128 }) { return false }
	address := ins.address
	control := int(ins.operands[ins.visible_count - 1].immediate & 255)
	a := read_vector(mut f, block, &ins.operands[first], 128, address)
	b := extra_read_low(mut f, block, src, if src.kind == .memory { 32 } else { 128 }, address)
	from := if src.kind == .memory { 0 } else { control >> 6 }
	to := (control >> 4) & 3
	mut values := []int{cap: 4}
	for i in 0 .. 4 {
		values << if (control >> i) & 1 != 0 {
			constant(mut f, block, 0, 32, address)
		} else if i == to {
			vector_element(mut f, block, &b, from, 32, address)
		} else {
			vector_element(mut f, block, &a, i, 32, address)
		}
	}
	extra_write(mut f, block, ins, &values, 32)
	return true
}

fn extra_broadcast(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	bits := extra_bits(ins)
	src_index := 1 + vector_mask_operands(ins)
	if ins.encoding !in [.vex, .evex] || bits == 0 || ins.visible_count != src_index + 1 {
		return false
	}
	address := ins.address
	if name.ends_with('128') {
		if bits != 256 || !vector_operand(&ins.operands[src_index], 128) { return false }
		input := read_vector(mut f, block, &ins.operands[src_index], 128, address)
		values := [input[0], input[1], input[0], input[1]]
		write_vector(mut f, block, &ins.operands[0], &values, 256, true, address)
		return true
	}
	element_bits := if *name == 'pbroadcastb' {
		8
	} else if *name == 'pbroadcastw' {
		16
	} else if *name in ['broadcastss', 'pbroadcastd'] {
		32
	} else {
		64
	}
	if !scalar_vector_operand(&ins.operands[src_index], element_bits) { return false }
	value := read_vector_scalar(mut f, block, &ins.operands[src_index], element_bits, address)
	values := []int{len: bits / element_bits, init: value}
	extra_write(mut f, block, ins, &values, element_bits)
	return true
}

fn extra_cross_half(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	if ins.encoding != .vex || !extra_immediate(ins) { return false }
	address := ins.address
	dst := &ins.operands[0]
	control := int(ins.operands[ins.visible_count - 1].immediate & 255)
	if name.starts_with('extract') {
		if ins.visible_count != 3 || !vector_operand(dst, 128) || (dst.kind == .reg && dst.reg.width() != 128) || !vector_operand(&ins.operands[1], 256) {
			return false
		}
		input := read_vector(mut f, block, &ins.operands[1], 256, address)
		at := 2 * (control & 1)
		values := [input[at], input[at + 1]]
		write_vector(mut f, block, dst, &values, 128, true, address)
		return true
	}
	if extra_bits(ins) != 256 || ins.visible_count != 4 || !vector_operand(&ins.operands[1], 256) {
		return false
	}
	insert := name.starts_with('insert')
	if !vector_operand(&ins.operands[2], if insert { 128 } else { 256 }) { return false }
	mut a := read_vector(mut f, block, &ins.operands[1], 256, address)
	b := read_vector(mut f, block, &ins.operands[2], if insert { 128 } else { 256 }, address)
	if insert {
		at := 2 * (control & 1)
		a[at] = b[0]
		a[at + 1] = b[1]
		write_vector(mut f, block, dst, &a, 256, true, address)
	} else {
		mut values := []int{cap: 4}
		for half in 0 .. 2 {
			pick := control >> (4 * half)
			for lane in 0 .. 2 {
				values << if pick & 8 != 0 {
					constant(mut f, block, 0, 64, address)
				} else if pick & 3 < 2 {
					a[2 * (pick & 1) + lane]
				} else {
					b[2 * (pick & 1) + lane]
				}
			}
		}
		write_vector(mut f, block, dst, &values, 256, true, address)
	}
	return true
}
