// vtest vflags: -ownership
// SPDX-License-Identifier: MIT
module ir

fn test_intrinsic_model_classification_is_explicit() {
	for name in ['pdep', 'pext', 'crc32_8', 'crc32_16', 'crc32_32', 'crc32_64', 'pshufb', 'pclmulqdq',
		'x87_add', 'x87_to_f64', 'x87_prem', 'arm64_atomic_rmw'] {
		assert intrinsic_has_model(&name)
	}
	for name in ['unknown', 'crc32_128', 'x87_unknown', 'arm64_pacia', 'aesenc'] {
		assert !intrinsic_has_model(&name)
	}
}

fn append_test_intrinsic(mut f Function, block int, name string, args []int, widths []int, pure bool) []int {
	site := f.add_intrinsic(IntrinsicSite{ name: name, args: args, result_bits: widths.clone(), pure: pure })
	token := f.append(block, Inst{ op: .intrinsic, bits: 64, imm: u64(site) })
	mut values := []int{}
	for index, bits in widths {
		values << f.append(block, Inst{ op: .intrinsic_result, bits: bits, a: token, imm: u64(index) })
	}
	return values
}

fn test_intrinsic_purity_variadic_liveness_and_common_subexpressions() {
	mut before := new_function('intrinsic_cse', 0, .sysv)
	b := before.add_block(0)
	a := before.append(b, Inst{ op: .get_reg, bits: 64, reg: 7 })
	mask := before.append(b, Inst{ op: .get_reg, bits: 64, reg: 6 })
	x := append_test_intrinsic(mut before, b, 'pdep', [a, mask], [64], true)
	y := append_test_intrinsic(mut before, b, 'pdep', [a, mask], [64], true)
	z := before.append(b, Inst{ op: .bxor, bits: 64, a: x[0], b: y[0] })
	append_test_intrinsic(mut before, b, 'aesimc', [a, mask], [64, 64], true)
	append_test_intrinsic(mut before, b, 'cpuid', [a, mask], [32, 32, 32, 32], false)
	append_test_intrinsic(mut before, b, 'cpuid', [a, mask], [32, 32, 32, 32], false)
	before.set_term(b, Term{ kind: .ret, value: z })
	mut after := before.clone()
	optimize(mut after) or { panic(err) }
	mut impure := 0
	for inst in after.insts {
		if inst.op == .intrinsic {
			assert !after.intrinsics[int(inst.imm)].pure
			impure++
		}
	}
	assert impure == 2
	assert after.insts[after.blocks[after.entry].term.value].op == .constant
	immutable := ConstMemory(EmptyConstMemory{})
	stats := check_equivalent(&before, &after, &EquivOptions{ runs: 32 }, &immutable) or { panic(err) }
	assert stats.events == 32 * 3
}

fn test_exact_intrinsics_constant_fold_and_keep_tuple_projections_typed() {
	mut before := new_function('intrinsic_constant', 0, .sysv)
	b := before.add_block(0)
	a := before.append(b, Inst{ op: .constant, bits: 64, imm: 0x76543210fedcba98 })
	mask := before.append(b, Inst{ op: .constant, bits: 64, imm: 0x1f00100110110110 })
	deposited := append_test_intrinsic(mut before, b, 'pdep', [a, mask], [64], true)
	extracted := append_test_intrinsic(mut before, b, 'pext', [deposited[0], mask], [64], true)
	before.set_term(b, Term{ kind: .ret, value: extracted[0] })
	mut after := before.clone()
	optimize(mut after) or { panic(err) }
	assert after.insts[after.blocks[after.entry].term.value].op == .constant
	regs := []u64{len: register_count}
	memory := map[u64]u8{}
	a_result := evaluate(&before, &regs, &memory, 1000) or { panic(err) }
	b_result := evaluate(&after, &regs, &memory, 1000) or { panic(err) }
	assert a_result.return_value == b_result.return_value
	assert a_result.return_value == 0xa98
	mut malformed := before.clone()
	for id in 0 .. malformed.insts.len {
		if malformed.insts[id].op == .intrinsic_result {
			malformed.insts[id].imm = 9
			break
		}
	}
	verify(&malformed) or {
		assert err.msg().contains('intrinsic')
		return
	}
	assert false, 'bad result projection was accepted'
}

fn test_fused_arithmetic_single_rounding_and_explicit_round_modes() {
	assert eval_scalar(.ffma, 32, 0x3f800001, 0x3f7ffffe, 0xbf800000, 32, 32, 0) or { panic(err) } == 0xa8800000
	assert eval_scalar(.ffma, 64, 0x3ff0000000000001, 0x3feffffffffffffe, 0xbff0000000000000, 64, 64, 0) or { panic(err) } == 0xb970000000000000
	for mode, expected in [u64(0x80000000), 0xbf800000, 0x80000000, 0x80000000] {
		assert eval_float_round(32, 0xbf000000, mode) or { panic(err) } == expected
	}
	for mode, expected in [u64(0x4000000000000000), 0x4000000000000000, 0x4008000000000000,
		0x4000000000000000] {
		assert eval_float_round(64, 0x4004000000000000, mode) or { panic(err) } == expected
	}
	assert eval_float_round(32, 0xff812345, 0) or { panic(err) } == 0xffc12345
	assert eval_float_round(64, 0x7ff0000000000001, 0) or { panic(err) } == 0x7ff8000000000001
	assert eval_float_round(64, 0xfff0000000000000, 0) or { panic(err) } == 0xfff0000000000000
}
