// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn vector_mask_operands(ins &x86.Instruction) int {
	return if ins.encoding == .evex && ins.visible_count >= 2 && ins.operands[1].reg.is_mask() {
		1
	} else {
		0
	}
}

fn evex_has_mask(ins &x86.Instruction) bool {
	return vector_mask_operands(ins) == 1 && ins.operands[1].reg != .k0
}

fn evex_broadcast(ins &x86.Instruction, src &x86.Operand, element int) bool {
	// These packed operations have no scalar memory encoding except broadcast.
	return ins.encoding == .evex && src.kind == .memory && src.width == element
}

fn read_vector_with_broadcast(mut f ir.Function, block int, src &x86.Operand, bits int, element int, broadcast bool, address u64) []int {
	if !broadcast { return read_vector(mut f, block, src, bits, address) }
	value := read_vector_scalar(mut f, block, src, element, address)
	values := []int{len: bits / element, init: value}
	return join_vector_elements(mut f, block, &values, element, address)
}

fn evex_mask_lanes(mut f ir.Function, block int, ins &x86.Instruction, lanes &[]int, element int) []int {
	address := ins.address
	mask := read_register(mut f, block, ins.operands[1].reg, address)
	old := if ins.evex_zeroing {
		[]int{}
	} else {
		read_vector(mut f, block, &ins.operands[0], lanes.len * 64, address)
	}
	mut result := []int{cap: lanes.len * 64 / element}
	for i in 0 .. lanes.len * 64 / element {
		active := f.append(block, ir.Inst{ op: .extract, bits: 1, a: mask, imm: u64(i), address: address })
		value := vector_element(mut f, block, lanes, i, element, address)
		fallback := if ins.evex_zeroing {
			constant(mut f, block, 0, element, address)
		} else {
			vector_element(mut f, block, &old, i, element, address)
		}
		result << select_value(mut f, block, active, value, fallback, element, address)
	}
	return join_vector_elements(mut f, block, &result, element, address)
}

fn lift_evex(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.evex_sae || !ins.mnemonic.starts_with('v') { return false }
	masked := evex_has_mask(ins)
	// Fault suppression requires evaluating each masked memory access conditionally.
	if masked && (ins.reads_memory || ins.writes_memory) { return false }
	name := ins.mnemonic[1..]
	match name {
		'movups', 'movupd', 'movaps', 'movapd', 'movdqa32', 'movdqa64', 'movdqu8', 'movdqu16',
		'movdqu32', 'movdqu64' {
			return lift_vector_move(mut f, block, ins, &name)
		}
		'addps', 'addpd', 'subps', 'subpd', 'mulps', 'mulpd', 'divps', 'divpd', 'minps', 'minpd',
		'maxps', 'maxpd', 'sqrtps', 'sqrtpd' {
			return lift_vector_float(mut f, block, ins, &name)
		}
		'addss', 'addsd', 'subss', 'subsd', 'mulss', 'mulsd', 'divss', 'divsd', 'minss', 'minsd',
		'maxss', 'maxsd', 'sqrtss', 'sqrtsd' {
			return !masked && lift_vector_float(mut f, block, ins, &name)
		}
		'ucomiss', 'ucomisd', 'comiss', 'comisd' {
			return lift_float_compare(mut f, block, ins, &name)
		}
		'broadcastss', 'broadcastsd' {
			return !masked && extra_broadcast(mut f, block, ins, &name)
		}
		'extractf32x4', 'extractf32x8', 'extractf64x2', 'extractf64x4', 'extracti32x4',
		'extracti32x8', 'extracti64x2', 'extracti64x4' {
			return !masked && lift_evex_extract(mut f, block, ins)
		}
		else {
			if name.starts_with('fm') || name.starts_with('fnm') {
				return !masked && extra_fma(mut f, block, ins, &name)
			}
			return lift_evex_integer(mut f, block, ins, &name)
		}
	}
}

fn lift_evex_extract(mut f ir.Function, block int, ins &x86.Instruction) bool {
	src_index := 1 + vector_mask_operands(ins)
	if ins.visible_count != src_index + 2 || !extra_immediate(ins) { return false }
	dst := &ins.operands[0]
	src := &ins.operands[src_index]
	if src.kind != .reg || vector_number(src.reg) < 0 || src.width !in [256, 512]
		|| dst.width !in [128, 256] || src.width <= dst.width || !vector_operand(dst, dst.width) {
		return false
	}
	count := dst.width / 64
	at := int(ins.operands.last().immediate & u64(src.width / dst.width - 1)) * count
	address := ins.address
	// A destination can alias the source. Snapshot the selected lanes first.
	mut lanes := []int{cap: count}
	for lane in at .. at + count {
		lanes << read_root(mut f, block, lane_root(vector_number(src.reg), lane), 64, address)
	}
	write_vector(mut f, block, dst, &lanes, dst.width, true, address)
	return true
}

fn lift_evex_integer(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	op := match *name {
		'paddb', 'paddw', 'paddd', 'paddq' { ir.Op.add }
		'psubb', 'psubw', 'psubd', 'psubq' { ir.Op.sub }
		'pmullw', 'pmulld', 'pmullq' { ir.Op.mul }
		'pandd', 'pandq' { ir.Op.band }
		'pord', 'porq' { ir.Op.bor }
		'pxord', 'pxorq' { ir.Op.bxor }
		else { return false }
	}
	bits := extra_bits(ins)
	first, second := vector_sources(ins)
	if bits == 0 || ins.visible_count != second + 1 || !vector_operand(&ins.operands[first], bits) {
		return false
	}
	element := extra_element_bits(name)
	src := &ins.operands[second]
	broadcast := evex_broadcast(ins, src, element)
	if !broadcast && !vector_operand(src, bits) { return false }
	address := ins.address
	a := read_vector(mut f, block, &ins.operands[first], bits, address)
	b := read_vector_with_broadcast(mut f, block, src, bits, element, broadcast, address)
	mut values := []int{cap: bits / element}
	for i in 0 .. bits / element {
		x := vector_element(mut f, block, &a, i, element, address)
		y := vector_element(mut f, block, &b, i, element, address)
		values << binary(mut f, block, op, x, y, element, address)
	}
	mut lanes := join_vector_elements(mut f, block, &values, element, address)
	if evex_has_mask(ins) { lanes = evex_mask_lanes(mut f, block, ins, &lanes, element) }
	write_vector(mut f, block, &ins.operands[0], &lanes, bits, true, address)
	return true
}

fn lift_vector_mask(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.encoding != .vex || !ins.mnemonic.starts_with('k') || ins.mnemonic.len < 4 {
		return false
	}
	name := ins.mnemonic[..ins.mnemonic.len - 1]
	bits := extra_element_bits(&ins.mnemonic)
	address := ins.address
	if name == 'kmov' && ins.visible_count == 2 {
		src := &ins.operands[1]
		dst := &ins.operands[0]
		value := read_operand(mut f, block, src, bits, address)
		if dst.reg.is_mask() {
			set_root(mut f, block, dst.reg.root(), fit(mut f, block, value, 64, false, address), 64, address)
		} else {
			write_operand(mut f, block, dst, value, address)
		}
		return true
	}
	op := match name {
		'kand', 'kandn' { ir.Op.band }
		'kor' { ir.Op.bor }
		'kxor', 'kxnor' { ir.Op.bxor }
		'kadd' { ir.Op.add }
		'knot' { ir.Op.bit_not }
		else { return false }
	}
	if ins.visible_count != (if op == .bit_not { 2 } else { 3 }) { return false }
	mut a := read_operand(mut f, block, &ins.operands[1], bits, address)
	if name == 'kandn' { a = unary(mut f, block, .bit_not, a, bits, address) }
	mut value := if op == .bit_not {
		unary(mut f, block, op, a, bits, address)
	} else {
		b := read_operand(mut f, block, &ins.operands[2], bits, address)
		binary(mut f, block, op, a, b, bits, address)
	}
	if name == 'kxnor' { value = unary(mut f, block, .bit_not, value, bits, address) }
	set_root(mut f, block, ins.operands[0].reg.root(), fit(mut f, block, value, 64, false, address), 64, address)
	return true
}
