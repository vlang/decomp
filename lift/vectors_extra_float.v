// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn extra_float_predicate(mut f ir.Function, block int, code int, a int, b int, address u64) int {
	match code {
		0 { return binary(mut f, block, .feq, a, b, 1, address) }
		1 { return binary(mut f, block, .flt, a, b, 1, address) }
		2 { return binary(mut f, block, .fle, a, b, 1, address) }
		3 { return binary(mut f, block, .funordered, a, b, 1, address) }
		4, 5, 6, 7 {
			op := if code == 4 {
				ir.Op.feq
			} else if code == 5 {
				ir.Op.flt
			} else if code == 6 {
				ir.Op.fle
			} else {
				ir.Op.funordered
			}
			value := binary(mut f, block, op, a, b, 1, address)
			return unary(mut f, block, .bit_not, value, 1, address)
		}
		8, 9, 10 {
			op := if code == 8 {
				ir.Op.feq
			} else if code == 9 {
				ir.Op.flt
			} else {
				ir.Op.fle
			}
			value := binary(mut f, block, op, a, b, 1, address)
			unordered := binary(mut f, block, .funordered, a, b, 1, address)
			return binary(mut f, block, .bor, value, unordered, 1, address)
		}
		11 { return constant(mut f, block, 0, 1, address) }
		12 {
			equal := binary(mut f, block, .feq, a, b, 1, address)
			unordered := binary(mut f, block, .funordered, a, b, 1, address)
			value := binary(mut f, block, .bor, equal, unordered, 1, address)
			return unary(mut f, block, .bit_not, value, 1, address)
		}
		13 { return binary(mut f, block, .fle, b, a, 1, address) }
		14 { return binary(mut f, block, .flt, b, a, 1, address) }
		else { return constant(mut f, block, 1, 1, address) }
	}
}

fn extra_float(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	bits := extra_bits(ins)
	if bits == 0 { return false }
	address := ins.address
	vex := ins.encoding == .vex
	scalar := name.ends_with('ss') || name.ends_with('sd')
	element_bits := if name.ends_with('ps') || name.ends_with('ss') { 32 } else { 64 }
	first, second := vector_sources(ins)
	if name.starts_with('round') {
		count := if scalar { second + 2 } else { 3 }
		source_index := if scalar { second } else { 1 }
		if ins.visible_count != count || !extra_immediate(ins) || (scalar && bits != 128) {
			return false
		}
		if scalar && !vector_operand(&ins.operands[first], 128) { return false }
		if !vector_operand(&ins.operands[source_index], if scalar { element_bits } else { bits }) {
			return false
		}
		control := ins.operands[count - 1].immediate & 7
		mode := if control < 4 { control } else { u64(0) }
		if scalar {
			mut base := read_vector(mut f, block, &ins.operands[first], 128, address)
			value := read_vector_scalar(mut f, block, &ins.operands[source_index], element_bits, address)
			result := f.append(block, ir.Inst{ op: .fround, a: value, bits: element_bits, imm: mode, address: address })
			base[0] = if element_bits == 64 {
				result
			} else {
				f.append(block, ir.Inst{ op: .insert, bits: 64, a: base[0], b: result, address: address })
			}
			write_vector(mut f, block, &ins.operands[0], &base, 128, vex, address)
		} else {
			input := read_vector(mut f, block, &ins.operands[1], bits, address)
			mut values := []int{cap: bits / element_bits}
			for i in 0 .. bits / element_bits {
				value := vector_element(mut f, block, &input, i, element_bits, address)
				values << f.append(block, ir.Inst{ op: .fround, a: value, bits: element_bits, imm: mode, address: address })
			}
			extra_write(mut f, block, ins, &values, element_bits)
		}
		return true
	}
	if name.starts_with('cmp') {
		if ins.visible_count != second + 2 || !extra_immediate(ins) || !vector_operand(&ins.operands[first], bits) || !vector_operand(&ins.operands[second], if scalar {
			element_bits
		} else {
			bits
		}) || (scalar && bits != 128) {
			return false
		}
		code := int(ins.operands[ins.visible_count - 1].immediate & if vex {
			u64(15)
		} else {
			u64(7)
		})
		mut a := read_vector(mut f, block, &ins.operands[first], bits, address)
		if scalar {
			x := vector_element(mut f, block, &a, 0, element_bits, address)
			y := read_vector_scalar(mut f, block, &ins.operands[second], element_bits, address)
			holds := extra_float_predicate(mut f, block, code, x, y, address)
			result := fit(mut f, block, holds, element_bits, true, address)
			a[0] = if element_bits == 64 {
				result
			} else {
				f.append(block, ir.Inst{ op: .insert, bits: 64, a: a[0], b: result, address: address })
			}
			write_vector(mut f, block, &ins.operands[0], &a, 128, vex, address)
		} else {
			b := read_vector(mut f, block, &ins.operands[second], bits, address)
			mut values := []int{cap: bits / element_bits}
			for i in 0 .. bits / element_bits {
				x := vector_element(mut f, block, &a, i, element_bits, address)
				y := vector_element(mut f, block, &b, i, element_bits, address)
				holds := extra_float_predicate(mut f, block, code, x, y, address)
				values << fit(mut f, block, holds, element_bits, true, address)
			}
			extra_write(mut f, block, ins, &values, element_bits)
		}
		return true
	}
	if !extra_binary_shape(ins, 0) { return false }
	a := read_vector(mut f, block, &ins.operands[first], bits, address)
	b := read_vector(mut f, block, &ins.operands[second], bits, address)
	mut values := []int{cap: bits / element_bits}
	per_half := 128 / element_bits
	for i in 0 .. bits / element_bits {
		base := i / per_half * per_half
		k := i % per_half
		mut x := 0
		mut y := 0
		if name.starts_with('addsub') {
			x = vector_element(mut f, block, &a, i, element_bits, address)
			y = vector_element(mut f, block, &b, i, element_bits, address)
		} else if k < per_half / 2 {
			x = vector_element(mut f, block, &a, base + 2 * k, element_bits, address)
			y = vector_element(mut f, block, &a, base + 2 * k + 1, element_bits, address)
		} else {
			x = vector_element(mut f, block, &b, base + 2 * (k - per_half / 2), element_bits, address)
			y = vector_element(mut f, block, &b, base + 2 * (k - per_half / 2) + 1, element_bits, address)
		}
		op := if name.starts_with('hsub') || (name.starts_with('addsub') && i % 2 == 0) {
			ir.Op.fsub
		} else {
			ir.Op.fadd
		}
		values << binary(mut f, block, op, x, y, element_bits, address)
	}
	extra_write(mut f, block, ins, &values, element_bits)
	return true
}

fn extra_fma(mut f ir.Function, block int, ins &x86.Instruction, name &string) bool {
	first, second := vector_sources(ins)
	if ins.encoding !in [.vex, .evex] || ins.visible_count != second + 1 || name.len < 10 {
		return false
	}
	suffix := name[name.len - 2..]
	if suffix !in ['ps', 'pd', 'ss', 'sd'] { return false }
	order := name[name.len - 5..name.len - 2]
	kind := name[..name.len - 5]
	if order !in ['132', '213', '231'] || kind !in ['fmadd', 'fmsub', 'fnmadd', 'fnmsub', 'fmaddsub',
		'fmsubadd'] {
		return false
	}
	scalar := suffix in ['ss', 'sd']
	if scalar && kind in ['fmaddsub', 'fmsubadd'] { return false }
	bits := extra_bits(ins)
	element_bits := if suffix in ['ps', 'ss'] { 32 } else { 64 }
	source_bits := if scalar { element_bits } else { bits }
	right := &ins.operands[second]
	broadcast := !scalar && evex_broadcast(ins, right, element_bits)
	if bits == 0 || (scalar && bits != 128) || !vector_operand(&ins.operands[first], source_bits)
		|| (!broadcast && !vector_operand(right, source_bits)) {
		return false
	}
	address := ins.address
	mut a := read_vector(mut f, block, &ins.operands[0], bits, address)
	b := extra_read_low(mut f, block, &ins.operands[first], source_bits, address)
	c := if broadcast {
		read_vector_with_broadcast(mut f, block, right, bits, element_bits, true, address)
	} else {
		extra_read_low(mut f, block, right, source_bits, address)
	}
	mut values := []int{cap: bits / element_bits}
	for i in 0 .. if scalar { 1 } else { bits / element_bits } {
		x1 := vector_element(mut f, block, &a, i, element_bits, address)
		x2 := vector_element(mut f, block, &b, i, element_bits, address)
		x3 := vector_element(mut f, block, &c, i, element_bits, address)
		mut m1 := if order == '132' { x1 } else { x2 }
		m2 := if order == '213' { x1 } else { x3 }
		mut addend := if order == '132' {
			x2
		} else if order == '213' {
			x3
		} else {
			x1
		}
		if kind in ['fnmadd', 'fnmsub'] {
			m1 = binary(mut f, block, .bxor, m1, constant(mut f, block, u64(1) << (element_bits - 1), element_bits, address), element_bits, address)
		}
		if kind in ['fmsub', 'fnmsub'] || (kind == 'fmaddsub' && i % 2 == 0) || (kind == 'fmsubadd' && i % 2 == 1) {
			addend = binary(mut f, block, .bxor, addend, constant(mut f, block, u64(1) << (element_bits - 1), element_bits, address), element_bits, address)
		}
		values << f.append(block, ir.Inst{ op: .ffma, a: m1, b: m2, c: addend, bits: element_bits, address: address })
	}
	if scalar {
		a[0] = if element_bits == 64 {
			values[0]
		} else {
			f.append(block, ir.Inst{ op: .insert, bits: 64, a: a[0], b: values[0], address: address })
		}
		write_vector(mut f, block, &ins.operands[0], &a, 128, true, address)
	} else {
		extra_write(mut f, block, ins, &values, element_bits)
	}
	return true
}
