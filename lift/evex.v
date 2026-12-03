// SPDX-License-Identifier: MIT
// EVEX element semantics. Masked memory is lowered to real control flow so an
// inactive element never evaluates a load/store or its faulting address.
// The model, like the existing SSE/AVX lifter, assumes masked FP exceptions.
module lift

import ir
import x86

enum EvexKind {
	operation
	move
	min_float
	max_float
	and_not
	saturate
	average
	abs
	compare
	float_compare
}

struct EvexForm {
	kind      EvexKind
	op        ir.Op
	bits      int
	unary     bool
	scalar    bool
	broadcast bool
	signed    bool
	subtract  bool
	uniform   bool
	predicate int = -1
	aligned   bool
}

fn evex_form(ins &x86.Instruction) ?EvexForm {
	name := ins.mnemonic
	if name in ['vmovups', 'vmovaps', 'vmovupd', 'vmovapd', 'vmovdqu8', 'vmovdqu16', 'vmovdqu32',
		'vmovdqu64', 'vmovdqa32', 'vmovdqa64', 'vmovss', 'vmovsd', 'vpbroadcastb', 'vpbroadcastw',
		'vpbroadcastd', 'vpbroadcastq', 'vbroadcastss', 'vbroadcastsd'] {
		bits := if name.ends_with('8') || name.ends_with('b') {
			8
		} else if name.ends_with('16') || name.ends_with('w') {
			16
		} else if name.ends_with('64') || name.ends_with('q') || name.ends_with('pd') || name.ends_with('sd') {
			64
		} else {
			32
		}
		return EvexForm{
			kind:      .move
			bits:      bits
			unary:     true
			scalar:    name in [
				'vmovss',
				'vmovsd',
			]
			broadcast: name.contains('broadcast')
			aligned:   name in ['vmovaps', 'vmovapd', 'vmovdqa32', 'vmovdqa64']
		}
	}
	if name in ['vaddps', 'vaddpd', 'vaddss', 'vaddsd', 'vsubps', 'vsubpd', 'vsubss', 'vsubsd',
		'vmulps', 'vmulpd', 'vmulss', 'vmulsd', 'vdivps', 'vdivpd', 'vdivss', 'vdivsd', 'vsqrtps',
		'vsqrtpd', 'vsqrtss', 'vsqrtsd', 'vminps', 'vminpd', 'vminss', 'vminsd', 'vmaxps', 'vmaxpd',
		'vmaxss', 'vmaxsd'] {
		op := if name.starts_with('vadd') {
			ir.Op.fadd
		} else if name.starts_with('vsub') {
			ir.Op.fsub
		} else if name.starts_with('vmul') {
			ir.Op.fmul
		} else if name.starts_with('vdiv') {
			ir.Op.fdiv
		} else {
			ir.Op.fsqrt
		}
		kind := if name.starts_with('vmin') {
			EvexKind.min_float
		} else if name.starts_with('vmax') {
			EvexKind.max_float
		} else {
			EvexKind.operation
		}
		return EvexForm{
			kind:   kind
			op:     op
			bits:   if name.ends_with('ps') || name.ends_with('ss') {
				32
			} else {
				64
			}
			unary:  name.starts_with('vsqrt')
			scalar: name.ends_with('ss') || name.ends_with('sd')
		}
	}
	if name in ['vpandd', 'vpandq', 'vpandnd', 'vpandnq', 'vpord', 'vporq', 'vpxord', 'vpxorq',
		'vandps', 'vandpd', 'vandnps', 'vandnpd', 'vorps', 'vorpd', 'vxorps', 'vxorpd'] {
		op := if name.starts_with('vpand') || name.starts_with('vand') {
			ir.Op.band
		} else if name.starts_with('vpor') || name.starts_with('vor') {
			ir.Op.bor
		} else {
			ir.Op.bxor
		}
		return EvexForm{
			kind: if name.contains('andn') {
				EvexKind.and_not
			} else {
				EvexKind.operation
			}
			op:   op
			bits: if name.ends_with('q') || name.ends_with('pd') { 64 } else { 32 }
		}
	}
	if name in ['vpaddb', 'vpaddw', 'vpaddd', 'vpaddq', 'vpsubb', 'vpsubw', 'vpsubd', 'vpsubq',
		'vpmullw', 'vpmulld', 'vpmullq', 'vpmulhw', 'vpmulhuw', 'vpminsb', 'vpminsw', 'vpminsd',
		'vpminsq', 'vpminub', 'vpminuw', 'vpminud', 'vpminuq', 'vpmaxsb', 'vpmaxsw', 'vpmaxsd',
		'vpmaxsq', 'vpmaxub', 'vpmaxuw', 'vpmaxud', 'vpmaxuq'] {
		op := if name.starts_with('vpadd') {
			ir.Op.add
		} else if name.starts_with('vpsub') {
			ir.Op.sub
		} else if name == 'vpmulhw' {
			ir.Op.mul_hi_s
		} else if name == 'vpmulhuw' {
			ir.Op.mul_hi_u
		} else if name.starts_with('vpmull') {
			ir.Op.mul
		} else if name.starts_with('vpmins') {
			ir.Op.smin
		} else if name.starts_with('vpminu') {
			ir.Op.umin
		} else if name.starts_with('vpmaxs') {
			ir.Op.smax
		} else {
			ir.Op.umax
		}
		return EvexForm{ op: op, bits: extra_element_bits(&name) }
	}
	if name in ['vpaddsb', 'vpaddsw', 'vpaddusb', 'vpaddusw', 'vpsubsb', 'vpsubsw', 'vpsubusb',
		'vpsubusw'] {
		return EvexForm{ kind: .saturate, bits: extra_element_bits(&name), signed: !name.contains('us'), subtract: name.starts_with('vpsub') }
	}
	if name in ['vpavgb', 'vpavgw'] {
		return EvexForm{ kind: .average, bits: extra_element_bits(&name) }
	}
	if name in ['vpabsb', 'vpabsw', 'vpabsd', 'vpabsq'] {
		return EvexForm{ kind: .abs, bits: extra_element_bits(&name), unary: true }
	}
	if name in ['vpsllw', 'vpslld', 'vpsllq', 'vpsrlw', 'vpsrld', 'vpsrlq', 'vpsraw', 'vpsrad',
		'vpsraq', 'vpsllvw', 'vpsllvd', 'vpsllvq', 'vpsrlvw', 'vpsrlvd', 'vpsrlvq', 'vpsravw',
		'vpsravd', 'vpsravq', 'vprold', 'vprolq', 'vprord', 'vprorq', 'vprolvd', 'vprolvq', 'vprorvd',
		'vprorvq'] {
		op := if name.starts_with('vpsll') {
			ir.Op.shl
		} else if name.starts_with('vpsrl') {
			ir.Op.lshr
		} else if name.starts_with('vpsra') {
			ir.Op.ashr
		} else if name.starts_with('vprol') {
			ir.Op.rol
		} else {
			ir.Op.ror
		}
		return EvexForm{ op: op, bits: extra_element_bits(&name), uniform: !name[1..].contains('v') }
	}
	if name in ['vpcmpeqb', 'vpcmpeqw', 'vpcmpeqd', 'vpcmpeqq', 'vpcmpgtb', 'vpcmpgtw', 'vpcmpgtd',
		'vpcmpgtq', 'vpcmpb', 'vpcmpw', 'vpcmpd', 'vpcmpq', 'vpcmpub', 'vpcmpuw', 'vpcmpud', 'vpcmpuq'] {
		predicate := if name.starts_with('vpcmpeq') {
			0
		} else if name.starts_with('vpcmpgt') {
			6
		} else {
			-1
		}
		return EvexForm{ kind: .compare, bits: extra_element_bits(&name), signed: !name.starts_with('vpcmpu'), predicate: predicate }
	}
	if name in ['vcmpps', 'vcmppd', 'vcmpss', 'vcmpsd'] {
		return EvexForm{
			kind:   .float_compare
			bits:   if name.ends_with('ps') || name.ends_with('ss') {
				32
			} else {
				64
			}
			scalar: name.ends_with('ss') || name.ends_with('sd')
		}
	}
	return none
}

fn evex_operands(ins &x86.Instruction) []x86.Operand {
	mut result := []x86.Operand{}
	for index in 0 .. ins.visible_count {
		op := ins.operands[index]
		if index == 1 && op.kind == .reg && is_opmask(op.reg) { continue }
		result << op
	}
	return result
}

fn evex_read_element(mut f ir.Function, block int, op &x86.Operand, element int, bits int, broadcast bool, address u64) int {
	index := if broadcast { 0 } else { element }
	if op.kind == .reg && vector_number(op.reg) >= 0 {
		root := lane_root(vector_number(op.reg), index * bits / 64)
		value := read_root(mut f, block, root, 64, address)
		return if bits == 64 {
			value
		} else {
			f.append(block, ir.Inst{ op: .extract, bits: bits, a: value, imm: u64(index * bits % 64), address: address })
		}
	}
	if op.kind == .memory {
		base := memory_address(mut f, block, op, address)
		at := if index == 0 {
			base
		} else {
			binary(mut f, block, .add, base, constant(mut f, block, u64(index * bits / 8), 64, address), 64, address)
		}
		return unary(mut f, block, .load, at, bits, address)
	}
	return read_operand(mut f, block, op, bits, address)
}

fn evex_write_element(mut f ir.Function, block int, op &x86.Operand, element int, bits int, value int, address u64) {
	if op.kind == .memory {
		base := memory_address(mut f, block, op, address)
		at := if element == 0 {
			base
		} else {
			binary(mut f, block, .add, base, constant(mut f, block, u64(element * bits / 8), 64, address), 64, address)
		}
		binary(mut f, block, .store, at, value, bits, address)
	} else {
		root := if is_opmask(op.reg) {
			op.reg.root()
		} else {
			lane_root(vector_number(op.reg), element * bits / 64)
		}
		old := read_root(mut f, block, root, 64, address)
		packed := if bits == 64 {
			value
		} else {
			f.append(block, ir.Inst{ op: .insert, bits: 64, a: old, b: value, imm: u64(element * bits % 64), address: address })
		}
		set_root(mut f, block, root, packed, 64, address)
	}
}

fn evex_integer_predicate(mut f ir.Function, block int, code int, a int, b int, signed bool, address u64) int {
	if code in [3, 7] { return constant(mut f, block, if code == 3 { 0 } else { 1 }, 1, address) }
	op := match code {
		0 { ir.Op.eq }
		1 {
			if signed { ir.Op.slt } else { ir.Op.ult }
		}
		2 {
			if signed { ir.Op.sle } else { ir.Op.ule }
		}
		4 { ir.Op.ne }
		5 {
			if signed { ir.Op.sge } else { ir.Op.uge }
		}
		else {
			if signed { ir.Op.sgt } else { ir.Op.ugt }
		}
	}
	return binary(mut f, block, op, a, b, 1, address)
}

fn evex_source_element(mut f ir.Function, block int, op &x86.Operand, snapshot &[]int, element int, bits int, broadcast bool, address u64) int {
	if snapshot.len == 0 {
		return evex_read_element(mut f, block, op, element, bits, broadcast, address)
	}
	index := if broadcast { 0 } else { element }
	value := snapshot[index * bits / 64]
	return if bits == 64 {
		value
	} else {
		f.append(block, ir.Inst{ op: .extract, bits: bits, a: value, imm: u64(index * bits % 64), address: address })
	}
}

fn evex_calculate(mut f ir.Function, block int, ins &x86.Instruction, operands &[]x86.Operand, snapshots &[][]int, form EvexForm, element int) int {
	address := ins.address
	last := if form.kind in [.compare, .float_compare] && form.predicate < 0 {
		operands.len - 2
	} else {
		operands.len - 1
	}
	right := operands[last]
	left := operands[1]
	right_snapshot := snapshots[last]
	left_snapshot := snapshots[1]
	input_bits := if form.uniform && right.kind != .imm { 64 } else { form.bits }
	b := evex_source_element(mut f, block, &right, &right_snapshot, if form.uniform {
		0
	} else {
		element
	}, input_bits, form.broadcast || ins.broadcast != 0, address)
	if form.kind == .move { return fit(mut f, block, b, form.bits, false, address) }
	if form.kind == .abs {
		return binary(mut f, block, .smax, b, unary(mut f, block, .neg, b, form.bits, address), form.bits, address)
	}
	if form.unary { return unary(mut f, block, form.op, b, form.bits, address) }
	a := evex_source_element(mut f, block, &left, &left_snapshot, element, form.bits, false, address)
	match form.kind {
		.min_float, .max_float {
			pick := binary(mut f, block, .flt, if form.kind == .min_float { a } else { b }, if form.kind == .min_float {
				b
			} else {
				a
			}, 1, address)
			return select_value(mut f, block, pick, a, b, form.bits, address)
		}
		.and_not {
			return binary(mut f, block, .band, unary(mut f, block, .bit_not, a, form.bits, address), b, form.bits, address)
		}
		.saturate {
			return extra_saturate(mut f, block, a, b, form.bits, form.signed, form.subtract, address)
		}
		.average {
			x := fit(mut f, block, a, form.bits + 1, false, address)
			y := fit(mut f, block, b, form.bits + 1, false, address)
			one := constant(mut f, block, 1, form.bits + 1, address)
			sum := binary(mut f, block, .add, binary(mut f, block, .add, x, y, form.bits + 1, address), one, form.bits + 1, address)
			return fit(mut f, block, binary(mut f, block, .lshr, sum, one, form.bits + 1, address), form.bits, false, address)
		}
		.compare {
			return evex_integer_predicate(mut f, block, if form.predicate >= 0 {
				form.predicate
			} else {
				int(operands.last().immediate & 7)
			}, a, b, form.signed, address)
		}
		.float_compare {
			return extra_float_predicate(mut f, block, int(operands.last().immediate & 15), a, b, address)
		}
		else { return binary(mut f, block, form.op, a, b, form.bits, address) }
	}
}

fn lift_evex(mut f ir.Function, block int, ins &x86.Instruction) ?int {
	if next := lift_gather_scatter(mut f, block, ins) { return next }
	if ins.encoding != .evex || ins.locked || ins.rep || ins.repne || ins.rounding > 1 || ins.visible_count < 3 || ins.mask_mode !in [
		1,
		2,
		3,
	] {
		return none
	}
	ops := evex_operands(ins)
	form := evex_form(ins)?
	dst := &ops[0]
	comparison := form.kind in [.compare, .float_compare]
	expected := if comparison && form.predicate < 0 {
		4
	} else if form.unary && !form.scalar {
		2
	} else {
		3
	}
	if ops.len != expected && !(form.scalar && form.kind == .move && ops.len == 2) { return none }
	if comparison && (dst.kind != .reg || !is_opmask(dst.reg)) { return none }
	if !comparison && dst.kind != .memory && !(dst.kind == .reg && vector_number(dst.reg) >= 0) {
		return none
	}
	if dst.kind == .memory && form.kind != .move { return none }
	if comparison && form.predicate < 0 && ops.last().kind != .imm { return none }
	for op in ops {
		if op.kind !in [.reg, .memory, .imm] { return none }
		if op.kind == .reg && vector_number(op.reg) < 0 && !is_opmask(op.reg) && !(form.broadcast && op.reg.is_gpr()) {
			return none
		}
	}
	bits := if form.scalar {
		128
	} else if comparison {
		ins.vector_length
	} else if dst.kind == .reg {
		dst.reg.width()
	} else {
		dst.width
	}
	if bits !in [128, 256, 512] { return none }
	count := if form.scalar { 1 } else { bits / form.bits }
	masked := ins.mask_register != .k0 && is_opmask(ins.mask_register)
	mask := if masked {
		read_root(mut f, block, ins.mask_register.root(), 64, ins.address)
	} else {
		-1
	}
	// Every source denotes the pre-instruction value, including a broadcast or
	// uniform shift count that aliases a destination already being overwritten.
	// Memory remains in the guarded element blocks to preserve fault suppression.
	mut snapshots := [][]int{len: ops.len}
	for index in 1 .. ops.len {
		op := ops[index]
		if op.kind == .reg && vector_number(op.reg) >= 0 {
			snapshots[index] = read_vector(mut f, block, &op, op.reg.width(), ins.address)
		}
	}
	// Scalar register forms copy their remaining low 128 bits from SRC1 even
	// when the arithmetic lane is inactive. Snapshot before writing aliases.
	base := if form.scalar && !comparison && dst.kind == .reg {
		if ops.len == 3 {
			read_vector(mut f, block, &ops[1], 128, ins.address)
		} else {
			[constant(mut f, block, 0, 64, ins.address), constant(mut f, block, 0, 64, ins.address)]
		}
	} else {
		[]int{}
	}
	if comparison {
		opmask_write(mut f, block, dst.reg, constant(mut f, block, 0, 64, ins.address), ins.address)
	}
	memory := ops.any(it.kind == .memory)
	mut current := block
	for element in 0 .. count {
		enabled := if masked {
			f.append(current, ir.Inst{ op: .extract, bits: 1, a: mask, imm: u64(element), address: ins.address })
		} else {
			-1
		}
		out_bits := if comparison { 1 } else { form.bits }
		if masked && memory {
			active := synthetic_block(mut f)
			inactive := synthetic_block(mut f)
			next := synthetic_block(mut f)
			f.set_term(current, ir.Term{ kind: .branch, cond: enabled, target: active, other: inactive, address: ins.address })
			if form.aligned { evex_check_alignment(mut f, active, &ops, bits, ins.address) }
			value := evex_calculate(mut f, active, ins, &ops, &snapshots, form, element)
			evex_write_element(mut f, active, dst, element, out_bits, value, ins.address)
			if !comparison && dst.kind == .reg && ins.mask_mode == 3 {
				evex_write_element(mut f, inactive, dst, element, out_bits, constant(mut f, inactive, 0, out_bits, ins.address), ins.address)
			}
			f.set_term(active, ir.Term{ kind: .jump, target: next, address: ins.address })
			f.set_term(inactive, ir.Term{ kind: .jump, target: next, address: ins.address })
			current = next
		} else {
			if form.aligned && element == 0 {
				evex_check_alignment(mut f, current, &ops, bits, ins.address)
			}
			mut value := evex_calculate(mut f, current, ins, &ops, &snapshots, form, element)
			if masked {
				old := if comparison || ins.mask_mode == 3 {
					constant(mut f, current, 0, out_bits, ins.address)
				} else {
					evex_read_element(mut f, current, dst, element, out_bits, false, ins.address)
				}
				value = select_value(mut f, current, enabled, value, old, out_bits, ins.address)
			}
			evex_write_element(mut f, current, dst, element, out_bits, value, ins.address)
		}
	}
	if dst.kind == .reg && !comparison {
		if form.scalar {
			low := read_root(mut f, current, lane_root(vector_number(dst.reg), 0), 64, ins.address)
			merged := if form.bits == 64 {
				low
			} else {
				f.append(current, ir.Inst{ op: .insert, bits: 64, a: base[0], b: fit(mut f, current, low, 32, false, ins.address), imm: 0, address: ins.address })
			}
			set_root(mut f, current, lane_root(vector_number(dst.reg), 0), merged, 64, ins.address)
			set_root(mut f, current, lane_root(vector_number(dst.reg), 1), base[1], 64, ins.address)
		}
		zero := constant(mut f, current, 0, 64, ins.address)
		for lane in bits / 64 .. 8 {
			set_root(mut f, current, lane_root(vector_number(dst.reg), lane), zero, 64, ins.address)
		}
	}
	return current
}

fn evex_check_alignment(mut f ir.Function, block int, ops &[]x86.Operand, bits int, address u64) {
	for op in *ops {
		if op.kind != .memory { continue }
		pointer := memory_address(mut f, block, &op, address)
		low := binary(mut f, block, .band, pointer, constant(mut f, block, u64(bits / 8 - 1), 64, address), 64, address)
		bad := binary(mut f, block, .ne, low, constant(mut f, block, 0, 64, address), 1, address)
		f.append(block, ir.Inst{ op: .trap_if, bits: 0, a: bad, address: address })
	}
}
