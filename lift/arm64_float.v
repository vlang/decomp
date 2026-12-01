// SPDX-License-Identifier: MIT
// Scalar FP follows the default FPCR environment, as the existing FP IR does.
module lift

import ir
import x86

fn arm64_float_power(exponent int, bits int) u64 {
	return if bits == 32 { u64(exponent + 127) << 23 } else { u64(exponent + 1023) << 52 }
}

fn arm64_float_neg(mut f ir.Function, block int, value int, bits int, address u64) int {
	return binary(mut f, block, .bxor, value, constant(mut f, block, u64(1) << (bits - 1), bits, address), bits, address)
}

// Shared FP arithmetic has x86 NaN rules. Express Arm's default AH=DN=0
// policy in the IR so its interpreter, optimizer and emitted C agree on every
// host: invalid results are positive canonical NaNs, and the first signaling
// NaN precedes every quiet NaN. Inputs are ordered by architectural priority.
fn arm64_float_nan_result(mut f ir.Function, block int, value int, inputs &[]int, bits int, address u64) int {
	default_nan := constant(mut f, block, if bits == 32 {
		u64(0x7fc00000)
	} else {
		u64(0x7ff8000000000000)
	}, bits, address)
	quiet_bit := constant(mut f, block, if bits == 32 { u64(1) << 22 } else { u64(1) << 51 }, bits, address)
	zero := constant(mut f, block, 0, bits, address)
	invalid := binary(mut f, block, .funordered, value, value, 1, address)
	mut result := select_value(mut f, block, invalid, default_nan, value, bits, address)
	mut nan_inputs := []int{cap: inputs.len}
	mut signal_inputs := []int{cap: inputs.len}
	mut quieted := []int{cap: inputs.len}
	for input in *inputs {
		nan := binary(mut f, block, .funordered, input, input, 1, address)
		quiet := binary(mut f, block, .band, input, quiet_bit, bits, address)
		signal := binary(mut f, block, .band, nan, binary(mut f, block, .eq, quiet, zero, 1, address), 1, address)
		nan_inputs << nan
		signal_inputs << signal
		quieted << binary(mut f, block, .bor, input, quiet_bit, bits, address)
	}
	for i in 0 .. inputs.len {
		index := inputs.len - 1 - i
		result = select_value(mut f, block, nan_inputs[index], quieted[index], result, bits, address)
	}
	for i in 0 .. inputs.len {
		index := inputs.len - 1 - i
		result = select_value(mut f, block, signal_inputs[index], quieted[index], result, bits, address)
	}
	return result
}

fn arm64_float_typed_result(mut f ir.Function, block int, value int, bits int, address u64) int {
	// Normalization produces only quiet NaNs. Same-width conversion is therefore
	// bit-identical and retains explicit floating-result evidence for recovery.
	return unary(mut f, block, .fconvert, value, bits, address)
}

fn arm64_float_fma_result(mut f ir.Function, block int, value int, a int, b int, c int, bits int, address u64) int {
	// FPMulAdd processes the addend before the multiplicands. The operands here
	// already include FMSUB/FNMADD/FNMSUB's specified sign changes.
	inputs := [c, a, b]
	mut result := arm64_float_nan_result(mut f, block, value, &inputs, bits, address)
	zero := constant(mut f, block, 0, bits, address)
	mask := constant(mut f, block, (u64(1) << (bits - 1)) - 1, bits, address)
	infinity := constant(mut f, block, if bits == 32 {
		u64(0x7f800000)
	} else {
		u64(0x7ff0000000000000)
	}, bits, address)
	quiet_bit := constant(mut f, block, if bits == 32 { u64(1) << 22 } else { u64(1) << 51 }, bits, address)
	abs_a := binary(mut f, block, .band, a, mask, bits, address)
	abs_b := binary(mut f, block, .band, b, mask, bits, address)
	inf_a := binary(mut f, block, .eq, abs_a, infinity, 1, address)
	inf_b := binary(mut f, block, .eq, abs_b, infinity, 1, address)
	zero_a := binary(mut f, block, .eq, abs_a, zero, 1, address)
	zero_b := binary(mut f, block, .eq, abs_b, zero, 1, address)
	left := binary(mut f, block, .band, inf_a, zero_b, 1, address)
	right := binary(mut f, block, .band, inf_b, zero_a, 1, address)
	invalid_product := binary(mut f, block, .bor, left, right, 1, address)
	nan_c := binary(mut f, block, .funordered, c, c, 1, address)
	quiet_c := binary(mut f, block, .ne, binary(mut f, block, .band, c, quiet_bit, bits, address), zero, 1, address)
	quiet_nan_c := binary(mut f, block, .band, nan_c, quiet_c, 1, address)
	invalid := binary(mut f, block, .band, quiet_nan_c, invalid_product, 1, address)
	// A quiet-NaN addend does not suppress the invalid 0*infinity product.
	default_nan := constant(mut f, block, if bits == 32 {
		u64(0x7fc00000)
	} else {
		u64(0x7ff8000000000000)
	}, bits, address)
	result = select_value(mut f, block, invalid, default_nan, result, bits, address)
	return arm64_float_typed_result(mut f, block, result, bits, address)
}

fn lift_arm64_float(mut f ir.Function, block int, ins &x86.Instruction) bool {
	// Advanced SIMD has the same mnemonics but different lane/write semantics.
	if ins.word & 0x10000000 == 0 || ins.visible_count < 2 { return false }
	name := &ins.mnemonic
	address := ins.address
	dst := &ins.operands[0]
	bits := dst.width
	if bits !in [32, 64] { return false }
	if *name in ['fcmp', 'fcmpe', 'fccmp', 'fccmpe'] {
		if ins.visible_count != if *name in ['fccmp', 'fccmpe'] { 3 } else { 2 } { return false }
		a := arm64_read_operand(mut f, block, dst, bits, address)
		b := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		less := binary(mut f, block, .flt, a, b, 1, address)
		equal := binary(mut f, block, .feq, a, b, 1, address)
		unordered := binary(mut f, block, .funordered, a, b, 1, address)
		carry := unary(mut f, block, .bit_not, less, 1, address)
		mut flags := [less, equal, carry, unordered]!
		if *name in ['fccmp', 'fccmpe'] {
			cond := arm64_condition(mut f, block, ins.arm_condition, address)
			for i in 0 .. 4 {
				fallback := constant(mut f, block, (ins.operands[2].immediate >> (3 - i)) & 1, 1, address)
				flags[i] = select_value(mut f, block, cond, flags[i], fallback, 1, address)
			}
		}
		arm64_set_flags(mut f, block, flags, address)
		return true
	}
	if dst.kind != .reg { return false }
	if *name == 'fmov' && ins.visible_count == 2 {
		value := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	if *name in ['scvtf', 'ucvtf', 'fcvtzs', 'fcvtzu', 'fcvt'] && ins.visible_count == 2 {
		src := &ins.operands[1]
		if src.width !in [32, 64] { return false }
		value := arm64_read_operand(mut f, block, src, src.width, address)
		result := if *name == 'scvtf' {
			unary(mut f, block, .sitofp, value, bits, address)
		} else if *name == 'ucvtf' {
			arm64_unsigned_to_float(mut f, block, value, src.width, bits, address)
		} else if *name == 'fcvt' {
			unary(mut f, block, .fconvert, value, bits, address)
		} else {
			arm64_float_to_integer(mut f, block, value, src.width, bits, *name == 'fcvtzs', address)
		}
		arm64_write_register(mut f, block, dst.reg, result, address)
		return true
	}
	if dst.reg.root() < x86.arm_v0 { return false }
	if *name in ['fneg', 'fabs', 'fsqrt', 'frintn', 'frintm', 'frintp', 'frintz', 'frinti', 'frintx'] && ins.visible_count == 2 {
		a := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		value := if *name == 'fneg' {
			arm64_float_neg(mut f, block, a, bits, address)
		} else if *name == 'fabs' {
			binary(mut f, block, .band, a, constant(mut f, block, (u64(1) << (bits - 1)) - 1, bits, address), bits, address)
		} else if *name == 'fsqrt' {
			raw := unary(mut f, block, .fsqrt, a, bits, address)
			inputs := [a]
			result := arm64_float_nan_result(mut f, block, raw, &inputs, bits, address)
			arm64_float_typed_result(mut f, block, result, bits, address)
		} else {
			mode := match *name {
				'frintm' { u64(1) }
				'frintp' { u64(2) }
				'frintz' { u64(3) }
				else { u64(0) }
			}
			f.append(block, ir.Inst{ op: .fround, bits: bits, a: a, imm: mode, address: address })
		}
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	if *name in ['fadd', 'fsub', 'fmul', 'fnmul', 'fdiv', 'fcsel', 'fmax', 'fmin', 'fmaxnm', 'fminnm'] && ins.visible_count == 3 {
		a := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		b := arm64_read_operand(mut f, block, &ins.operands[2], bits, address)
		mut value := -1
		if *name == 'fcsel' {
			cond := arm64_condition(mut f, block, ins.arm_condition, address)
			value = select_value(mut f, block, cond, a, b, bits, address)
		} else if *name in ['fmax', 'fmin', 'fmaxnm', 'fminnm'] {
			value = arm64_float_minmax(mut f, block, a, b, bits, name.starts_with('fmin'), name.ends_with('nm'), address)
		} else {
			op := match *name {
				'fadd' { ir.Op.fadd }
				'fsub' { ir.Op.fsub }
				'fdiv' { ir.Op.fdiv }
				else { ir.Op.fmul }
			}
			value = binary(mut f, block, op, a, b, bits, address)
			inputs := [a, b]
			value = arm64_float_nan_result(mut f, block, value, &inputs, bits, address)
			if *name == 'fnmul' { value = arm64_float_neg(mut f, block, value, bits, address) }
			value = arm64_float_typed_result(mut f, block, value, bits, address)
		}
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	if *name in ['fmadd', 'fmsub', 'fnmadd', 'fnmsub'] && ins.visible_count == 4 {
		mut a := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		b := arm64_read_operand(mut f, block, &ins.operands[2], bits, address)
		mut c := arm64_read_operand(mut f, block, &ins.operands[3], bits, address)
		if *name in ['fmsub', 'fnmadd'] { a = arm64_float_neg(mut f, block, a, bits, address) }
		if *name in ['fnmadd', 'fnmsub'] { c = arm64_float_neg(mut f, block, c, bits, address) }
		raw := f.append(block, ir.Inst{ op: .ffma, bits: bits, a: a, b: b, c: c, address: address })
		value := arm64_float_fma_result(mut f, block, raw, a, b, c, bits, address)
		arm64_write_register(mut f, block, dst.reg, value, address)
		return true
	}
	return false
}

fn arm64_unsigned_to_float(mut f ir.Function, block int, value int, input_bits int, bits int, address u64) int {
	if input_bits < 64 {
		return unary(mut f, block, .sitofp, fit(mut f, block, value, 64, false, address), bits, address)
	}
	high := f.append(block, ir.Inst{ op: .extract, bits: 1, a: value, imm: 63, address: address })
	one := constant(mut f, block, 1, 64, address)
	half := binary(mut f, block, .lshr, value, one, 64, address)
	odd := binary(mut f, block, .band, value, one, 64, address)
	rounded_half := binary(mut f, block, .bor, half, odd, 64, address)
	input := select_value(mut f, block, high, rounded_half, value, 64, address)
	fp := unary(mut f, block, .sitofp, input, bits, address)
	doubled := binary(mut f, block, .fadd, fp, fp, bits, address)
	return select_value(mut f, block, high, doubled, fp, bits, address)
}

fn arm64_float_to_integer(mut f ir.Function, block int, value int, input_bits int, bits int, signed bool, address u64) int {
	zero := constant(mut f, block, 0, input_bits, address)
	nan := binary(mut f, block, .funordered, value, value, 1, address)
	if signed {
		upper := constant(mut f, block, arm64_float_power(bits - 1, input_bits), input_bits, address)
		lower := arm64_float_neg(mut f, block, upper, input_bits, address)
		too_large := binary(mut f, block, .fle, upper, value, 1, address)
		too_small := binary(mut f, block, .fle, value, lower, 1, address)
		mut result := unary(mut f, block, .fptosi_trunc, value, bits, address)
		result = select_value(mut f, block, too_large, constant(mut f, block, (u64(1) << (bits - 1)) - 1, bits, address), result, bits, address)
		result = select_value(mut f, block, too_small, constant(mut f, block, u64(1) << (bits - 1), bits, address), result, bits, address)
		return select_value(mut f, block, nan, constant(mut f, block, 0, bits, address), result, bits, address)
	}
	boundary := constant(mut f, block, arm64_float_power(bits - 1, input_bits), input_bits, address)
	upper := constant(mut f, block, arm64_float_power(bits, input_bits), input_bits, address)
	high := binary(mut f, block, .fle, boundary, value, 1, address)
	too_large := binary(mut f, block, .fle, upper, value, 1, address)
	negative := binary(mut f, block, .flt, value, zero, 1, address)
	low_input := binary(mut f, block, .fsub, value, boundary, input_bits, address)
	input := select_value(mut f, block, high, low_input, value, input_bits, address)
	low := unary(mut f, block, .fptosi_trunc, input, bits, address)
	high_result := binary(mut f, block, .bor, low, constant(mut f, block, u64(1) << (bits - 1), bits, address), bits, address)
	mut result := select_value(mut f, block, high, high_result, low, bits, address)
	result = select_value(mut f, block, too_large, constant(mut f, block, ir.width_mask(bits), bits, address), result, bits, address)
	invalid := binary(mut f, block, .bor, negative, nan, 1, address)
	return select_value(mut f, block, invalid, constant(mut f, block, 0, bits, address), result, bits, address)
}

fn arm64_float_minmax(mut f ir.Function, block int, a int, b int, bits int, minimum bool, numeric bool, address u64) int {
	less := binary(mut f, block, .flt, a, b, 1, address)
	equal := binary(mut f, block, .feq, a, b, 1, address)
	ordered := select_value(mut f, block, less, if minimum { a } else { b }, if minimum {
		b
	} else {
		a
	}, bits, address)
	tie := binary(mut f, block, if minimum { ir.Op.bor } else { ir.Op.band }, a, b, bits, address)
	mut result := select_value(mut f, block, equal, tie, ordered, bits, address)
	an := binary(mut f, block, .funordered, a, a, 1, address)
	bn := binary(mut f, block, .funordered, b, b, 1, address)
	quiet_bit := constant(mut f, block, if bits == 32 { u64(1) << 22 } else { u64(1) << 51 }, bits, address)
	zero := constant(mut f, block, 0, bits, address)
	a_quiet := binary(mut f, block, .band, a, quiet_bit, bits, address)
	b_quiet := binary(mut f, block, .band, b, quiet_bit, bits, address)
	asig := binary(mut f, block, .band, an, binary(mut f, block, .eq, a_quiet, zero, 1, address), 1, address)
	bsig := binary(mut f, block, .band, bn, binary(mut f, block, .eq, b_quiet, zero, 1, address), 1, address)
	mut payload := select_value(mut f, block, an, a, b, bits, address)
	payload = select_value(mut f, block, bsig, b, payload, bits, address)
	payload = select_value(mut f, block, asig, a, payload, bits, address)
	payload = binary(mut f, block, .bor, payload, quiet_bit, bits, address)
	if numeric {
		result = select_value(mut f, block, an, b, result, bits, address)
		result = select_value(mut f, block, bn, a, result, bits, address)
		both := binary(mut f, block, .band, an, bn, 1, address)
		signal := binary(mut f, block, .bor, asig, bsig, 1, address)
		nan := binary(mut f, block, .bor, both, signal, 1, address)
		return select_value(mut f, block, nan, payload, result, bits, address)
	}
	nan := binary(mut f, block, .bor, an, bn, 1, address)
	return select_value(mut f, block, nan, payload, result, bits, address)
}
