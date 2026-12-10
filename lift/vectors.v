// SPDX-License-Identifier: MIT
// SSE/AVX vectors use independent 64-bit lanes in the scalar IR. Legacy SSE
// writes preserve YMM upper halves; VEX.128 writes clear them explicitly.
module lift

import discover
import ir
import x86

fn vector_number(reg x86.Register) int { return reg.vector_number() }

fn lane_root(number int, lane int) int { return x86.vector_lane(number, lane) }

// Unknown effects must invalidate the same lanes that known vector operations use.
fn expand_vector_roots(roots []int) []int {
	mut out := []int{}
	for root in roots {
		out << root
		if root >= 23 && root < 39 {
			out << lane_root(root - 23, 0)
			out << lane_root(root - 23, 1)
		} else if root >= 39 && root < 55 {
			out << lane_root(root - 39, 2)
			out << lane_root(root - 39, 3)
		}
	}
	return out
}

// This is presentation evidence only: the ABI's vector result when no instruction
// writes its integer result. Calls and unknown effects still carry their own sets.
fn result_register(graph &discover.Function) int {
	mut integer_written := false
	mut vector_written := false
	for ins in graph.instructions {
		integer_written = integer_written || ins.write_regs.contains(0)
		vector_written = vector_written || ins.write_regs.contains(23)
	}
	return if !integer_written && vector_written { 70 } else { 0 }
}

fn vector_operand(op &x86.Operand, bits int) bool {
	return (op.kind == .reg && vector_number(op.reg) >= 0 && op.reg.width() >= bits)
		|| (op.kind == .memory && op.width >= bits)
}

fn scalar_vector_operand(op &x86.Operand, bits int) bool {
	return (op.kind == .reg && vector_number(op.reg) >= 0) || (op.kind == .memory && op.width >= bits)
}

fn read_vector(mut f ir.Function, block int, op &x86.Operand, bits int, address u64) []int {
	mut values := []int{cap: bits / 64}
	if op.kind == .reg {
		for lane in 0 .. bits / 64 {
			values << read_root(mut f, block, lane_root(vector_number(op.reg), lane), 64, address)
		}
	} else {
		base := memory_address(mut f, block, op, address)
		for lane in 0 .. bits / 64 {
			pointer := if lane == 0 {
				base
			} else {
				binary(mut f, block, .add, base, constant(mut f, block, u64(lane * 8), 64, address), 64, address)
			}
			values << unary(mut f, block, .load, pointer, 64, address)
		}
	}
	return values
}

fn read_vector_scalar(mut f ir.Function, block int, op &x86.Operand, bits int, address u64) int {
	if op.kind == .reg && vector_number(op.reg) >= 0 {
		value := read_root(mut f, block, lane_root(vector_number(op.reg), 0), 64, address)
		return fit(mut f, block, value, bits, false, address)
	}
	return read_operand(mut f, block, op, bits, address)
}

fn write_vector(mut f ir.Function, block int, op &x86.Operand, lanes &[]int, bits int, clear_upper bool, address u64) {
	if op.kind == .reg {
		number := vector_number(op.reg)
		for lane, value in *lanes {
			set_root(mut f, block, lane_root(number, lane), value, 64, address)
		}
		if clear_upper && bits < 512 {
			zero := constant(mut f, block, 0, 64, address)
			for lane in bits / 64 .. 8 {
				set_root(mut f, block, lane_root(number, lane), zero, 64, address)
			}
		}
	} else {
		base := memory_address(mut f, block, op, address)
		for lane, value in *lanes {
			pointer := if lane == 0 {
				base
			} else {
				binary(mut f, block, .add, base, constant(mut f, block, u64(lane * 8), 64, address), 64, address)
			}
			binary(mut f, block, .store, pointer, value, 64, address)
		}
	}
}

fn vector_element(mut f ir.Function, block int, lanes &[]int, element int, bits int, address u64) int {
	per_lane := 64 / bits
	value := lanes[element / per_lane]
	if bits == 64 { return value }
	return f.append(block, ir.Inst{ op: .extract, bits: bits, a: value, imm: u64((element % per_lane) * bits), address: address })
}

fn join_vector_elements(mut f ir.Function, block int, values &[]int, bits int, address u64) []int {
	mut lanes := []int{}
	per_lane := 64 / bits
	for lane in 0 .. values.len / per_lane {
		if bits == 64 {
			lanes << values[lane]
			continue
		}
		mut packed := constant(mut f, block, 0, 64, address)
		for element in 0 .. per_lane {
			packed = f.append(block, ir.Inst{ op: .insert, bits: 64, a: packed, b: values[lane * per_lane + element], imm: u64(element * bits), address: address })
		}
		lanes << packed
	}
	return lanes
}

fn lift_vector(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.locked || ins.rep || ins.repne { return false }
	if ins.encoding == .evex { return lift_evex(mut f, block, ins) }
	if ins.encoding !in [.legacy, .vex] { return false }
	if lift_vector_mask(mut f, block, ins) { return true }
	if lift_vector_intrinsic(mut f, block, ins) { return true }
	if lift_vector_extra(mut f, block, ins) { return true }
	name := if ins.encoding == .vex && ins.mnemonic.starts_with('v') {
		ins.mnemonic[1..]
	} else {
		ins.mnemonic.clone()
	}
	if name in ['zeroupper', 'zeroall'] {
		zero := constant(mut f, block, 0, 64, ins.address)
		for number in 0 .. 16 {
			for lane in (if name == 'zeroall' { 0 } else { 2 }) .. 8 {
				set_root(mut f, block, lane_root(number, lane), zero, 64, ins.address)
			}
		}
		return true
	}
	if ins.visible_count == 0 { return false }
	if name in ['movups', 'movaps', 'movupd', 'movapd', 'movdqu', 'movdqa'] {
		return lift_vector_move(mut f, block, ins, &name)
	}
	if name in ['movd', 'movq'] { return lift_vector_gpr_move(mut f, block, ins, &name) }
	if name in ['movss', 'movsd'] { return lift_vector_scalar_move(mut f, block, ins, &name) }
	if name in ['comiss', 'ucomiss', 'comisd', 'ucomisd'] {
		return lift_float_compare(mut f, block, ins, &name)
	}
	if name.starts_with('cvt') { return lift_vector_convert(mut f, block, ins, &name) }
	if name in ['addss', 'addsd', 'subss', 'subsd', 'mulss', 'mulsd', 'divss', 'divsd', 'sqrtss',
		'sqrtsd', 'minss', 'minsd', 'maxss', 'maxsd', 'addps', 'addpd', 'subps', 'subpd', 'mulps',
		'mulpd', 'divps', 'divpd', 'sqrtps', 'sqrtpd', 'minps', 'minpd', 'maxps', 'maxpd'] {
		return lift_vector_float(mut f, block, ins, &name)
	}
	if name in ['pxor', 'pand', 'pandn', 'por', 'xorps', 'xorpd', 'andps', 'andpd', 'andnps', 'andnpd',
		'orps', 'orpd'] {
		return lift_vector_bitwise(mut f, block, ins, &name)
	}
	if name in ['paddb', 'paddw', 'paddd', 'paddq', 'psubb', 'psubw', 'psubd', 'psubq', 'pmullw',
		'pmulld', 'pcmpeqb', 'pcmpeqw', 'pcmpeqd', 'pcmpeqq', 'pcmpgtb', 'pcmpgtw', 'pcmpgtd',
		'pcmpgtq', 'pminub', 'pminuw', 'pminud', 'pminsb', 'pminsw', 'pminsd', 'pmaxub', 'pmaxuw',
		'pmaxud', 'pmaxsb', 'pmaxsw', 'pmaxsd', 'pavgb', 'pavgw'] {
		return lift_vector_integer(mut f, block, ins, &name)
	}
	if name in ['pshufd', 'pshuflw', 'pshufhw'] {
		return lift_vector_shuffle(mut f, block, ins, &name)
	}
	if name in ['punpcklbw', 'punpcklwd', 'punpckldq', 'punpcklqdq', 'punpckhbw', 'punpckhwd',
		'punpckhdq', 'punpckhqdq', 'unpcklps', 'unpcklpd', 'unpckhps', 'unpckhpd'] {
		return lift_vector_unpack(mut f, block, ins, &name)
	}
	return false
}

fn lift_vector_move(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	source_index := 1 + vector_mask_operands(ins)
	if ins.visible_count != source_index + 1 { return false }
	dst := &ins.operands[0]
	src := &ins.operands[source_index]
	bits := if dst.kind == .reg { dst.reg.width() } else { dst.width }
	if bits !in [128, 256, 512] || !vector_operand(dst, bits) || !vector_operand(src, bits) {
		return false
	}
	if *name in ['movaps', 'movapd', 'movdqa', 'movdqa32', 'movdqa64'] {
		for op in [*dst, *src] {
			if op.kind == .memory {
				pointer := memory_address(mut f, block, &op, ins.address)
				mask := constant(mut f, block, u64(bits / 8 - 1), 64, ins.address)
				low := binary(mut f, block, .band, pointer, mask, 64, ins.address)
				bad := binary(mut f, block, .ne, low, constant(mut f, block, 0, 64, ins.address), 1, ins.address)
				f.append(block, ir.Inst{ op: .trap_if, bits: 1, a: bad, address: ins.address })
			}
		}
	}
	mut values := read_vector(mut f, block, src, bits, ins.address)
	if evex_has_mask(ins) {
		element := match *name {
			'movdqu8' { 8 }
			'movdqu16' { 16 }
			'movupd', 'movapd', 'movdqa64', 'movdqu64' { 64 }
			else { 32 }
		}
		values = evex_mask_lanes(mut f, block, ins, &values, element)
	}
	write_vector(mut f, block, dst, &values, bits, ins.encoding != .legacy, ins.address)
	return true
}

fn lift_vector_gpr_move(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	if ins.visible_count != 2 { return false }
	dst := &ins.operands[0]
	src := &ins.operands[1]
	bits := if *name == 'movd' { 32 } else { 64 }
	dest_vector := dst.kind == .reg && vector_number(dst.reg) >= 0
	source_vector := src.kind == .reg && vector_number(src.reg) >= 0
	if !dest_vector && !source_vector { return false }
	if (!dest_vector && dst.kind !in [.reg, .memory]) || (!source_vector && src.kind !in [
		.reg,
		.memory,
	]) {
		return false
	}
	if !dest_vector && dst.kind == .reg && !dst.reg.is_gpr() { return false }
	if !source_vector && src.kind == .reg && !src.reg.is_gpr() { return false }
	value := read_vector_scalar(mut f, block, src, bits, ins.address)
	if dest_vector {
		low := fit(mut f, block, value, 64, false, ins.address)
		zero := constant(mut f, block, 0, 64, ins.address)
		lanes := [low, zero]
		write_vector(mut f, block, dst, &lanes, 128, ins.encoding == .vex, ins.address)
	} else {
		write_operand(mut f, block, dst, value, ins.address)
	}
	return true
}

fn lift_vector_scalar_move(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	if ins.visible_count !in [2, 3] { return false }
	bits := if *name == 'movss' { 32 } else { 64 }
	dst := &ins.operands[0]
	src := &ins.operands[ins.visible_count - 1]
	if !scalar_vector_operand(src, bits) || !scalar_vector_operand(dst, bits) { return false }
	if dst.kind == .memory {
		if ins.visible_count != 2 { return false }
		value := read_vector_scalar(mut f, block, src, bits, ins.address)
		write_operand(mut f, block, dst, value, ins.address)
		return true
	}
	if ins.visible_count == 3 && !vector_operand(&ins.operands[1], 128) { return false }
	if ins.encoding == .vex && src.kind == .reg && ins.visible_count != 3 { return false }
	value := read_vector_scalar(mut f, block, src, bits, ins.address)
	mut lanes := if ins.visible_count == 3 {
		read_vector(mut f, block, &ins.operands[1], 128, ins.address)
	} else if src.kind == .memory {
		[constant(mut f, block, 0, 64, ins.address), constant(mut f, block, 0, 64, ins.address)]
	} else {
		read_vector(mut f, block, dst, 128, ins.address)
	}
	lanes[0] = if bits == 64 {
		value
	} else {
		f.append(block, ir.Inst{ op: .insert, bits: 64, a: lanes[0], b: value, address: ins.address })
	}
	write_vector(mut f, block, dst, &lanes, 128, ins.encoding == .vex, ins.address)
	return true
}

fn vector_sources(ins &x86.Instruction) (int, int) {
	first := if ins.encoding == .legacy { 0 } else { 1 + vector_mask_operands(ins) }
	return first, first + 1
}

fn lift_vector_bitwise(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	count := if ins.encoding == .vex { 3 } else { 2 }
	if ins.visible_count != count { return false }
	dst := &ins.operands[0]
	bits := dst.reg.width()
	a_index, b_index := vector_sources(ins)
	if dst.kind != .reg || bits !in [128, 256] || !vector_operand(dst, bits) || !vector_operand(&ins.operands[a_index], bits) || !vector_operand(&ins.operands[b_index], bits) {
		return false
	}
	a := read_vector(mut f, block, &ins.operands[a_index], bits, ins.address)
	b := read_vector(mut f, block, &ins.operands[b_index], bits, ins.address)
	mut out := []int{}
	for i in 0 .. a.len {
		left := if name.contains('andn') {
			unary(mut f, block, .bit_not, a[i], 64, ins.address)
		} else {
			a[i]
		}
		op := if name.contains('xor') {
			ir.Op.bxor
		} else if *name in ['por', 'orps', 'orpd'] {
			ir.Op.bor
		} else {
			ir.Op.band
		}
		out << binary(mut f, block, op, left, b[i], 64, ins.address)
	}
	write_vector(mut f, block, dst, &out, bits, ins.encoding == .vex, ins.address)
	return true
}

fn float_result(mut f ir.Function, block int, name &string, a int, b int, bits int, address u64) int {
	if name.starts_with('min') || name.starts_with('max') {
		// SSE min/max return operand 2 for unordered or equal inputs, preserving
		// its NaN payload and the sign of zero rather than using a host min().
		cond := if name.starts_with('min') {
			binary(mut f, block, .flt, a, b, 1, address)
		} else {
			binary(mut f, block, .flt, b, a, 1, address)
		}
		return select_value(mut f, block, cond, a, b, bits, address)
	}
	if name.starts_with('sqrt') { return unary(mut f, block, .fsqrt, b, bits, address) }
	op := if name.starts_with('add') {
		ir.Op.fadd
	} else if name.starts_with('sub') {
		ir.Op.fsub
	} else if name.starts_with('mul') {
		ir.Op.fmul
	} else {
		ir.Op.fdiv
	}
	return binary(mut f, block, op, a, b, bits, address)
}

fn lift_vector_float(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	scalar := name.ends_with('ss') || name.ends_with('sd')
	element_bits := if name.ends_with('ss') || name.ends_with('ps') { 32 } else { 64 }
	unary_op := name.starts_with('sqrt') && !scalar
	mask_operands := vector_mask_operands(ins)
	count := mask_operands + if ins.encoding != .legacy && !unary_op { 3 } else { 2 }
	if ins.visible_count != count { return false }
	dst := &ins.operands[0]
	bits := dst.reg.width()
	if dst.kind != .reg || !vector_operand(dst, bits) || bits !in [128, 256, 512] || (scalar && bits != 128) {
		return false
	}
	a_index := if ins.encoding != .legacy && !unary_op { 1 + mask_operands } else { 0 }
	b_index := count - 1
	if !vector_operand(&ins.operands[a_index], bits) { return false }
	if scalar {
		if !scalar_vector_operand(&ins.operands[b_index], element_bits) { return false }
		mut base := read_vector(mut f, block, &ins.operands[a_index], 128, ins.address)
		a := fit(mut f, block, base[0], element_bits, false, ins.address)
		b := read_vector_scalar(mut f, block, &ins.operands[b_index], element_bits, ins.address)
		result := float_result(mut f, block, name, a, b, element_bits, ins.address)
		base[0] = if element_bits == 64 {
			result
		} else {
			f.append(block, ir.Inst{ op: .insert, bits: 64, a: base[0], b: result, address: ins.address })
		}
		write_vector(mut f, block, dst, &base, 128, ins.encoding != .legacy, ins.address)
	} else {
		rhs := &ins.operands[b_index]
		broadcast := evex_broadcast(ins, rhs, element_bits)
		if !broadcast && !vector_operand(rhs, bits) { return false }
		b := read_vector_with_broadcast(mut f, block, rhs, bits, element_bits, broadcast, ins.address)
		// Packed SQRT has no merge operand. Avoid a spurious dependency on the
		// old destination, including in unoptimized argument inference.
		a := if unary_op {
			[]int{}
		} else {
			read_vector(mut f, block, &ins.operands[a_index], bits, ins.address)
		}
		mut values := []int{}
		for i in 0 .. bits / element_bits {
			right := vector_element(mut f, block, &b, i, element_bits, ins.address)
			left := if unary_op {
				right
			} else {
				vector_element(mut f, block, &a, i, element_bits, ins.address)
			}
			values << float_result(mut f, block, name, left, right, element_bits, ins.address)
		}
		mut lanes := join_vector_elements(mut f, block, &values, element_bits, ins.address)
		if evex_has_mask(ins) { lanes = evex_mask_lanes(mut f, block, ins, &lanes, element_bits) }
		write_vector(mut f, block, dst, &lanes, bits, ins.encoding != .legacy, ins.address)
	}
	return true
}

fn lift_float_compare(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	if ins.visible_count != 2 { return false }
	bits := if name.ends_with('ss') { 32 } else { 64 }
	if !scalar_vector_operand(&ins.operands[0], bits) || !scalar_vector_operand(&ins.operands[1], bits) {
		return false
	}
	a := read_vector_scalar(mut f, block, &ins.operands[0], bits, ins.address)
	b := read_vector_scalar(mut f, block, &ins.operands[1], bits, ins.address)
	unord := binary(mut f, block, .funordered, a, b, 1, ins.address)
	equal := binary(mut f, block, .feq, a, b, 1, ins.address)
	less := binary(mut f, block, .flt, a, b, 1, ins.address)
	set_root(mut f, block, 16, binary(mut f, block, .bor, unord, less, 1, ins.address), 1, ins.address)
	set_root(mut f, block, 17, unord, 1, ins.address)
	set_root(mut f, block, 19, binary(mut f, block, .bor, unord, equal, 1, ins.address), 1, ins.address)
	zero := constant(mut f, block, 0, 1, ins.address)
	for flag in [18, 20, 21] { set_root(mut f, block, flag, zero, 1, ins.address) }
	return true
}

fn lift_vector_integer(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	count := if ins.encoding == .vex { 3 } else { 2 }
	if ins.visible_count != count { return false }
	dst := &ins.operands[0]
	bits := dst.reg.width()
	a_index, b_index := vector_sources(ins)
	if dst.kind != .reg || bits !in [128, 256] || !vector_operand(dst, bits) || !vector_operand(&ins.operands[a_index], bits) || !vector_operand(&ins.operands[b_index], bits) {
		return false
	}
	element_bits := if name.ends_with('b') {
		8
	} else if name.ends_with('w') {
		16
	} else if name.ends_with('d') {
		32
	} else {
		64
	}
	a := read_vector(mut f, block, &ins.operands[a_index], bits, ins.address)
	b := read_vector(mut f, block, &ins.operands[b_index], bits, ins.address)
	mut values := []int{}
	for i in 0 .. bits / element_bits {
		left := vector_element(mut f, block, &a, i, element_bits, ins.address)
		right := vector_element(mut f, block, &b, i, element_bits, ins.address)
		mut result := -1
		if name.starts_with('pcmp') {
			cond := binary(mut f, block, if name.starts_with('pcmpeq') {
				ir.Op.eq
			} else {
				ir.Op.sgt
			}, left, right, 1, ins.address)
			result = fit(mut f, block, cond, element_bits, true, ins.address)
		} else if name.starts_with('pavg') {
			wide_left := fit(mut f, block, left, element_bits + 1, false, ins.address)
			wide_right := fit(mut f, block, right, element_bits + 1, false, ins.address)
			sum := binary(mut f, block, .add, wide_left, wide_right, element_bits + 1, ins.address)
			one := constant(mut f, block, 1, element_bits + 1, ins.address)
			rounded := binary(mut f, block, .add, sum, one, element_bits + 1, ins.address)
			result = fit(mut f, block, binary(mut f, block, .lshr, rounded, one, element_bits + 1, ins.address), element_bits, false, ins.address)
		} else {
			op := if name.starts_with('padd') {
				ir.Op.add
			} else if name.starts_with('psub') {
				ir.Op.sub
			} else if name.starts_with('pmull') {
				ir.Op.mul
			} else if name.starts_with('pminu') {
				ir.Op.umin
			} else if name.starts_with('pmaxu') {
				ir.Op.umax
			} else if name.starts_with('pmins') {
				ir.Op.smin
			} else {
				ir.Op.smax
			}
			result = binary(mut f, block, op, left, right, element_bits, ins.address)
		}
		values << result
	}
	lanes := join_vector_elements(mut f, block, &values, element_bits, ins.address)
	write_vector(mut f, block, dst, &lanes, bits, ins.encoding == .vex, ins.address)
	return true
}

fn lift_vector_shuffle(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	if ins.visible_count != 3 || ins.operands[2].kind != .imm { return false }
	dst := &ins.operands[0]
	src := &ins.operands[1]
	bits := dst.reg.width()
	if dst.kind != .reg || bits !in [128, 256] || !vector_operand(dst, bits) || !vector_operand(src, bits) {
		return false
	}
	element_bits := if *name == 'pshufd' { 32 } else { 16 }
	a := read_vector(mut f, block, src, bits, ins.address)
	control := ins.operands[2].immediate
	mut values := []int{}
	per_half := 128 / element_bits
	for half in 0 .. bits / 128 {
		for i in 0 .. per_half {
			index := if *name == 'pshufd' {
				int((control >> (2 * i)) & 3)
			} else if *name == 'pshuflw' && i < 4 {
				int((control >> (2 * i)) & 3)
			} else if *name == 'pshufhw' && i >= 4 {
				4 + int((control >> (2 * (i - 4))) & 3)
			} else {
				i
			}
			values << vector_element(mut f, block, &a, half * per_half + index, element_bits, ins.address)
		}
	}
	lanes := join_vector_elements(mut f, block, &values, element_bits, ins.address)
	write_vector(mut f, block, dst, &lanes, bits, ins.encoding == .vex, ins.address)
	return true
}

fn lift_vector_unpack(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	count := if ins.encoding == .vex { 3 } else { 2 }
	if ins.visible_count != count { return false }
	dst := &ins.operands[0]
	bits := dst.reg.width()
	a_index, b_index := vector_sources(ins)
	if dst.kind != .reg || bits !in [128, 256] || !vector_operand(dst, bits) || !vector_operand(&ins.operands[a_index], bits) || !vector_operand(&ins.operands[b_index], bits) {
		return false
	}
	element_bits := if name.ends_with('bw') {
		8
	} else if name.ends_with('wd') {
		16
	} else if name.ends_with('qdq') || name.ends_with('pd') {
		64
	} else {
		32
	}
	high := name.contains('ckh')
	a := read_vector(mut f, block, &ins.operands[a_index], bits, ins.address)
	b := read_vector(mut f, block, &ins.operands[b_index], bits, ins.address)
	mut values := []int{}
	per_half := 128 / element_bits
	for half in 0 .. bits / 128 {
		for i in 0 .. per_half / 2 {
			index := half * per_half + (if high { per_half / 2 } else { 0 }) + i
			values << vector_element(mut f, block, &a, index, element_bits, ins.address)
			values << vector_element(mut f, block, &b, index, element_bits, ins.address)
		}
	}
	lanes := join_vector_elements(mut f, block, &values, element_bits, ins.address)
	write_vector(mut f, block, dst, &lanes, bits, ins.encoding == .vex, ins.address)
	return true
}
