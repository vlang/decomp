// SPDX-License-Identifier: MIT
// MMX data aliases the low 64 bits of the physical x87 registers. Its tag/TOP
// transitions are explicit, so a later EMMS or x87 instruction sees that state.
module lift

import ir
import x86

fn is_mmx(reg x86.Register) bool {
	return int(reg) >= int(x86.Register.mm0) && int(reg) <= int(x86.Register.mm7)
}

fn mmx_enter(mut f ir.Function, block int, address u64) {
	set_root(mut f, block, x86.root_fptw, constant(mut f, block, 0, 16, address), 16, address)
	sw := read_root(mut f, block, x86.root_fpsw, 16, address)
	set_root(mut f, block, x86.root_fpsw, binary(mut f, block, .band, sw, constant(mut f, block, 0xc7ff, 16, address), 16, address), 16, address)
}

fn mmx_write(mut f ir.Function, block int, op &x86.Operand, value int, address u64) {
	write_operand(mut f, block, op, value, address)
	if op.kind == .reg && is_mmx(op.reg) {
		set_root(mut f, block, x86.root_fpr0h + int(op.reg) - int(x86.Register.mm0), constant(mut f, block, 0xffff, 16, address), 16, address)
	}
}

fn lift_mmx(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if ins.encoding != .legacy || ins.locked || ins.rep || ins.repne { return false }
	name := &ins.mnemonic
	address := ins.address
	if *name == 'emms' {
		// Intel SDM Vol. 3A, Effects of MMX Instructions on x87 FPU State:
		// EMMS also resets TOP while preserving the other status bits.
		sw := read_root(mut f, block, x86.root_fpsw, 16, address)
		set_root(mut f, block, x86.root_fpsw, binary(mut f, block, .band, sw, constant(mut f, block, 0xc7ff, 16, address), 16, address), 16, address)
		set_root(mut f, block, x86.root_fptw, constant(mut f, block, 0xffff, 16, address), 16, address)
		return true
	}
	if ins.visible_count < 2 || !ins.operands.any(it.visible && it.kind == .reg && is_mmx(it.reg)) {
		return false
	}
	dst := &ins.operands[0]
	src := &ins.operands[1]
	if *name in ['movd', 'movq'] {
		if ins.visible_count != 2 { return false }
		bits := if *name == 'movd' { 32 } else { 64 }
		value := read_operand(mut f, block, src, bits, address)
		mmx_write(mut f, block, dst, fit(mut f, block, value, 64, false, address), address)
		mmx_enter(mut f, block, address)
		return true
	}
	if *name in ['movq2dq', 'movdq2q'] {
		if ins.visible_count != 2 { return false }
		if *name == 'movq2dq' {
			if !is_mmx(src.reg) || vector_number(dst.reg) < 0 { return false }
			value := read_operand(mut f, block, src, 64, address)
			values := [value, constant(mut f, block, 0, 64, address)]
			write_vector(mut f, block, dst, &values, 128, false, address)
		} else {
			if !is_mmx(dst.reg) || vector_number(src.reg) < 0 { return false }
			value := read_vector_scalar(mut f, block, src, 64, address)
			mmx_write(mut f, block, dst, value, address)
		}
		mmx_enter(mut f, block, address)
		return true
	}
	if *name == 'pmovmskb' {
		if ins.visible_count != 2 || dst.kind != .reg || !dst.reg.is_gpr() || !is_mmx(src.reg) {
			return false
		}
		value := read_operand(mut f, block, src, 64, address)
		mut out := constant(mut f, block, 0, 32, address)
		for i in 0 .. 8 {
			bit := f.append(block, ir.Inst{ op: .extract, a: value, bits: 1, imm: u64(8 * i + 7), address: address })
			out = f.append(block, ir.Inst{ op: .insert, a: out, b: bit, bits: 32, imm: u64(i), address: address })
		}
		write_operand(mut f, block, dst, out, address)
		mmx_enter(mut f, block, address)
		return true
	}
	if *name in ['pinsrw', 'pextrw'] {
		if ins.visible_count != 3 || ins.operands[2].kind != .imm { return false }
		if *name == 'pinsrw' && !is_mmx(dst.reg) { return false }
		if *name == 'pextrw' && !is_mmx(src.reg) { return false }
		at := (ins.operands[2].immediate & 3) * 16
		a := read_operand(mut f, block, if *name == 'pinsrw' { dst } else { src }, 64, address)
		if *name == 'pinsrw' {
			b := read_operand(mut f, block, src, 16, address)
			out := f.append(block, ir.Inst{ op: .insert, a: a, b: b, bits: 64, imm: at, address: address })
			mmx_write(mut f, block, dst, out, address)
		} else {
			out := f.append(block, ir.Inst{ op: .extract, a: a, bits: 16, imm: at, address: address })
			write_operand(mut f, block, dst, out, address)
		}
		mmx_enter(mut f, block, address)
		return true
	}
	if dst.kind != .reg || !is_mmx(dst.reg) { return false }
	if *name !in ['pxor', 'pand', 'pandn', 'por', 'paddb', 'paddw', 'paddd', 'paddq', 'psubb',
		'psubw', 'psubd', 'psubq', 'paddsb', 'paddsw', 'paddusb', 'paddusw', 'psubsb', 'psubsw',
		'psubusb', 'psubusw', 'pcmpeqb', 'pcmpeqw', 'pcmpeqd', 'pcmpgtb', 'pcmpgtw', 'pcmpgtd',
		'pminub', 'pminsw', 'pmaxub', 'pmaxsw', 'pavgb', 'pavgw', 'pmullw', 'pmulhw', 'pmulhuw',
		'pmuludq', 'pmaddwd', 'pmaddubsw', 'pmulhrsw', 'psadbw', 'psllw', 'pslld', 'psllq', 'psrlw',
		'psrld', 'psrlq', 'psraw', 'psrad', 'packsswb', 'packssdw', 'packuswb', 'punpcklbw', 'punpcklwd',
		'punpckldq', 'punpckhbw', 'punpckhwd', 'punpckhdq', 'pshufw', 'pshufb', 'palignr', 'phaddw',
		'phaddd', 'phaddsw', 'phsubw', 'phsubd', 'phsubsw', 'pabsb', 'pabsw', 'pabsd', 'psignb',
		'psignw', 'psignd'] {
		return false
	}
	if ins.visible_count != (if *name in ['pshufw', 'palignr'] { 3 } else { 2 }) { return false }
	if ins.visible_count == 3 && ins.operands[2].kind != .imm { return false }
	if src.kind != .memory && src.kind != .imm && !(src.kind == .reg && is_mmx(src.reg)) {
		return false
	}
	a := read_operand(mut f, block, dst, 64, address)
	b := read_operand(mut f, block, src, if src.kind == .imm { 8 } else { 64 }, address)
	mut result := -1
	if *name in ['pxor', 'pand', 'pandn', 'por'] {
		left := if *name == 'pandn' { unary(mut f, block, .bit_not, a, 64, address) } else { a }
		result = binary(mut f, block, if *name in ['pand', 'pandn'] {
			ir.Op.band
		} else if *name == 'por' {
			ir.Op.bor
		} else {
			ir.Op.bxor
		}, left, b, 64, address)
	} else if name.starts_with('punpck') || name.starts_with('pack') || *name in [
		'pshufw',
		'pshufb',
		'palignr',
	] {
		result = mmx_shuffle(mut f, block, ins, a, b)
	} else if *name in ['pmuludq', 'pmaddwd', 'pmaddubsw', 'pmulhrsw', 'psadbw'] || name.starts_with('phadd') || name.starts_with('phsub') {
		result = mmx_multiply_horizontal(mut f, block, ins, a, b)
	} else {
		bits := extra_element_bits(name)
		mut values := []int{}
		for element in 0 .. 64 / bits {
			x := vector_element(mut f, block, &[a], element, bits, address)
			y := if name.starts_with('psll') || name.starts_with('psrl') || name.starts_with('psra') {
				b
			} else {
				vector_element(mut f, block, &[b], element, bits, address)
			}
			mut value := -1
			if *name in ['paddsb', 'paddsw', 'paddusb', 'paddusw', 'psubsb', 'psubsw', 'psubusb',
				'psubusw'] {
				value = extra_saturate(mut f, block, x, y, bits, !name.contains('us'), name.starts_with('psub'), address)
			} else if name.starts_with('pcmp') {
				value = fit(mut f, block, binary(mut f, block, if name.starts_with('pcmpeq') {
					ir.Op.eq
				} else {
					ir.Op.sgt
				}, x, y, 1, address), bits, true, address)
			} else if name.starts_with('pabs') {
				value = binary(mut f, block, .smax, y, unary(mut f, block, .neg, y, bits, address), bits, address)
			} else if name.starts_with('psign') {
				zero := constant(mut f, block, 0, bits, address)
				negative := binary(mut f, block, .slt, y, zero, 1, address)
				picked := select_value(mut f, block, negative, unary(mut f, block, .neg, x, bits, address), x, bits, address)
				value = select_value(mut f, block, binary(mut f, block, .eq, y, zero, 1, address), zero, picked, bits, address)
			} else if name.starts_with('pavg') {
				one := constant(mut f, block, 1, bits + 1, address)
				sum := binary(mut f, block, .add, fit(mut f, block, x, bits + 1, false, address), fit(mut f, block, y, bits + 1, false, address), bits + 1, address)
				value = fit(mut f, block, binary(mut f, block, .lshr, binary(mut f, block, .add, sum, one, bits + 1, address), one, bits + 1, address), bits, false, address)
			} else {
				op := if name.starts_with('padd') {
					ir.Op.add
				} else if name.starts_with('psub') {
					ir.Op.sub
				} else if *name == 'pmullw' {
					ir.Op.mul
				} else if *name == 'pmulhw' {
					ir.Op.mul_hi_s
				} else if *name == 'pmulhuw' {
					ir.Op.mul_hi_u
				} else if name.starts_with('pminu') {
					ir.Op.umin
				} else if name.starts_with('pmaxu') {
					ir.Op.umax
				} else if name.starts_with('pmins') {
					ir.Op.smin
				} else if name.starts_with('pmaxs') {
					ir.Op.smax
				} else if name.starts_with('psll') {
					ir.Op.shl
				} else if name.starts_with('psrl') {
					ir.Op.lshr
				} else {
					ir.Op.ashr
				}
				value = binary(mut f, block, op, x, y, bits, address)
			}
			values << value
		}
		result = join_vector_elements(mut f, block, &values, bits, address)[0]
	}
	mmx_write(mut f, block, dst, result, address)
	mmx_enter(mut f, block, address)
	return true
}

fn mmx_shuffle(mut f ir.Function, block int, ins &x86.Instruction, a int, b int) int {
	name := &ins.mnemonic
	address := ins.address
	bits := if name.starts_with('punpck') {
		if name.ends_with('bw') {
			8
		} else if name.ends_with('wd') {
			16
		} else {
			32
		}
	} else if name.starts_with('pack') {
		if name.ends_with('wb') { 8 } else { 16 }
	} else if *name == 'pshufw' {
		16
	} else {
		8
	}
	mut values := []int{}
	for i in 0 .. 64 / bits {
		mut value := -1
		if name.starts_with('punpck') {
			index := i / 2 + if name.starts_with('punpckh') { 32 / bits } else { 0 }
			value = vector_element(mut f, block, &[if i % 2 == 0 { a } else { b }], index, bits, address)
		} else if name.starts_with('pack') {
			x := vector_element(mut f, block, &[if i < 32 / bits { a } else { b }], i % (32 / bits), bits * 2, address)
			value = extra_clamp(mut f, block, x, bits, name.starts_with('packss'), address)
		} else if *name == 'pshufw' {
			value = vector_element(mut f, block, &[b], int((ins.operands[2].immediate >> (2 * i)) & 3), 16, address)
		} else if *name == 'palignr' {
			index := i + int(ins.operands[2].immediate & 255)
			value = if index >= 16 {
				constant(mut f, block, 0, 8, address)
			} else {
				vector_element(mut f, block, &[if index < 8 { b } else { a }], index % 8, 8, address)
			}
		} else {
			control := vector_element(mut f, block, &[b], i, 8, address)
			index := binary(mut f, block, .band, control, constant(mut f, block, 7, 8, address), 8, address)
			shift := binary(mut f, block, .mul, index, constant(mut f, block, 8, 8, address), 8, address)
			picked := fit(mut f, block, binary(mut f, block, .lshr, a, shift, 64, address), 8, false, address)
			zero := f.append(block, ir.Inst{ op: .extract, bits: 1, a: control, imm: 7, address: address })
			value = select_value(mut f, block, zero, constant(mut f, block, 0, 8, address), picked, 8, address)
		}
		values << value
	}
	return join_vector_elements(mut f, block, &values, bits, address)[0]
}

fn mmx_multiply_horizontal(mut f ir.Function, block int, ins &x86.Instruction, a int, b int) int {
	name := &ins.mnemonic
	address := ins.address
	out_bits := if *name in ['pmuludq', 'psadbw'] {
		64
	} else if *name == 'pmaddwd' || name.ends_with('d') {
		32
	} else {
		16
	}
	mut values := []int{}
	for i in 0 .. 64 / out_bits {
		mut value := -1
		if *name == 'pmuludq' {
			value = binary(mut f, block, .mul, fit(mut f, block, fit(mut f, block, a, 32, false, address), 64, false, address), fit(mut f, block, fit(mut f, block, b, 32, false, address), 64, false, address), 64, address)
		} else if *name == 'psadbw' {
			value = constant(mut f, block, 0, 64, address)
			for j in 0 .. 8 {
				x := vector_element(mut f, block, &[a], j, 8, address)
				y := vector_element(mut f, block, &[b], j, 8, address)
				diff := binary(mut f, block, .sub, binary(mut f, block, .umax, x, y, 8, address), binary(mut f, block, .umin, x, y, 8, address), 8, address)
				value = binary(mut f, block, .add, value, fit(mut f, block, diff, 64, false, address), 64, address)
			}
		} else if *name == 'pmulhrsw' {
			x := fit(mut f, block, vector_element(mut f, block, &[a], i, 16, address), 32, true, address)
			y := fit(mut f, block, vector_element(mut f, block, &[b], i, 16, address), 32, true, address)
			product := binary(mut f, block, .mul, x, y, 32, address)
			rounded := binary(mut f, block, .add, product, constant(mut f, block, 0x4000, 32, address), 32, address)
			value = fit(mut f, block, binary(mut f, block, .ashr, rounded, constant(mut f, block, 15, 8, address), 32, address), 16, false, address)
		} else if name.starts_with('pmadd') {
			bits := if *name == 'pmaddwd' { 16 } else { 8 }
			mut sum := constant(mut f, block, 0, 32, address)
			for j in 0 .. 2 {
				x := fit(mut f, block, vector_element(mut f, block, &[a], 2 * i + j, bits, address), 32, bits == 16, address)
				y := fit(mut f, block, vector_element(mut f, block, &[b], 2 * i + j, bits, address), 32, true, address)
				sum = binary(mut f, block, .add, sum, binary(mut f, block, .mul, x, y, 32, address), 32, address)
			}
			value = if out_bits == 16 {
				extra_clamp(mut f, block, sum, 16, true, address)
			} else {
				sum
			}
		} else {
			source := if i < 32 / out_bits { a } else { b }
			index := 2 * (i % (32 / out_bits))
			x := vector_element(mut f, block, &[source], index, out_bits, address)
			y := vector_element(mut f, block, &[source], index + 1, out_bits, address)
			value = if name.ends_with('sw') {
				extra_saturate(mut f, block, x, y, out_bits, true, name.starts_with('phsub'), address)
			} else {
				binary(mut f, block, if name.starts_with('phsub') { ir.Op.sub } else { ir.Op.add }, x, y, out_bits, address)
			}
		}
		values << value
	}
	return join_vector_elements(mut f, block, &values, out_bits, address)[0]
}
