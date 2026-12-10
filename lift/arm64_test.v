// vtest vflags: -ownership
// Encodings below were independently assembled with LLVM 19's AArch64 target.
module lift

import arm64
import discover
import image
import ir
import math.bits as fbits
import os
import strconv
import x86

fn test_arm64_lifter_against_native_cpu() {
	$if arm64 && linux {
		source := os.join_path(@VMODROOT, 'lift', 'testdata', 'arm64_native.c')
		binary_path := os.join_path(os.vtmp_dir(), 'decomp_arm64_native_${os.getpid()}')
		defer { os.rm(binary_path) or {} }
		build := os.exec(['cc', '-O2', source, '-o', binary_path.clone()])
		assert build.exit_code == 0, build.output
		run := os.exec([binary_path.clone()])
		assert run.exit_code == 0, run.output
		memory := map[u64]u8{}
		mut cases := 0
		for line in run.output.split_into_lines() {
			parts := line.fields()
			assert parts.len in [7, 8]
			word := u32(strconv.parse_uint(parts[1], 16, 32)!)
			mut values := []u64{}
			for part in parts[2..] { values << strconv.parse_uint(part, 16, 64)! }
			mut regs := []u64{len: ir.register_count}
			if parts[0] == 'S' {
				assert parts.len == 7
				regs[x86.arm_x0 + 1] = values[0]
				regs[x86.arm_x0 + 2] = values[1]
				for i in 0 .. 4 { regs[x86.arm_n + i] = (values[2] >> (31 - i)) & 1 }
				result := run_arm64_test([word], &regs, &memory, x86.arm_x0)!
				assert result.return_value == values[3], line
				for i in 0 .. 4 {
					assert result.registers[x86.arm_n + i] == (values[4] >> (31 - i)) & 1, line
				}
			} else if parts[0] == 'F' {
				assert parts.len == 7
				regs[x86.arm_v0 + 2] = values[0]
				regs[x86.arm_v0 + 4] = values[1]
				regs[x86.arm_v0 + 6] = values[2]
				result := run_arm64_test([word], &regs, &memory, x86.arm_v0)!
				assert result.return_value == values[3], line
				assert result.registers[x86.arm_v0 + 1] == values[4], line
			} else {
				assert parts[0] == 'V' && parts.len == 8
				for i in 0 .. 4 { regs[x86.arm_v0 + 2 + i] = values[i] }
				result := run_arm64_test([word], &regs, &memory, x86.arm_v0)!
				assert result.return_value == values[4], line
				assert result.registers[x86.arm_v0 + 1] == values[5], line
			}
			cases++
		}
		assert cases == 520 // 168 integer/SIMD, 220 scalar FP and 132 NEON FP cases.
	} $else {
		eprintln('SKIP AArch64 native CPU oracle: requires an ARM64 Linux host')
	}
}

fn arm64_test_function(words &[]u32, result_root int) !ir.Function {
	mut f := ir.new_function('arm64_semantics', 0x1000, .aapcs64)
	block := f.add_block(0x1000)
	for i, word in *words {
		ins := arm64.decode_word(word, 0x1000 + u64(4 * i))!
		if !lift_arm64_instruction(mut f, block, &ins) { unknown(mut f, block, &ins) }
	}
	value := read_root(mut f, block, result_root, 64, 0x2000)
	f.set_term(block, ir.Term{ kind: .ret, value: value })
	ir.verify(&f)!
	return f
}

fn run_arm64_test(words []u32, registers &[]u64, memory &map[u64]u8, result_root int) !ir.EvalResult {
	before := arm64_test_function(&words, result_root)!
	assert before.effects.len == 0, 'unexpected unknown instruction in ${words}'
	original := ir.evaluate(&before, registers, memory, 100000)!
	mut optimized := before.clone()
	ir.optimize(mut optimized)!
	ir.verify(&optimized)!
	after := ir.evaluate(&optimized, registers, memory, 100000)!
	assert original.return_value == after.return_value
	for root in x86.arm_x0 .. ir.register_count {
		assert original.undefined_registers[root] == after.undefined_registers[root]
		if !original.undefined_registers[root] {
			assert original.registers[root] == after.registers[root]
		}
	}
	assert original.memory == after.memory
	ast := ir.lower_ast(&optimized)!
	ir.check_ast(&ast)!
	statement_result := ir.evaluate_ast(&ast, registers, memory, 100000)!
	assert statement_result.return_value == after.return_value
	assert statement_result.memory == after.memory
	return after
}

fn test_arm64_add_sub_flags_and_w_zero_extension() {
	mem := map[u64]u8{}
	for x in [u64(0), 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x1234567800000001] {
		for y in [u64(0), 1, 0x7fffffff, 0x80000000, 0xffffffff] {
			mut regs := []u64{len: ir.register_count}
			regs[x86.arm_x0] = ~u64(0)
			regs[x86.arm_x0 + 1] = x
			regs[x86.arm_x0 + 2] = y
			result := run_arm64_test([u32(0x2b020020)], &regs, &mem, x86.arm_x0)! // adds w0,w1,w2
			sum := u64(u32(x)) + u64(u32(y))
			signed_sum := i64(i32(x)) + i64(i32(y))
			assert result.return_value == u64(u32(sum))
			assert result.registers[x86.arm_n] == (sum >> 31) & 1
			assert result.registers[x86.arm_z] == if u32(sum) == 0 { u64(1) } else { u64(0) }
			assert result.registers[x86.arm_c] == sum >> 32
			assert result.registers[x86.arm_v] == if signed_sum < -2147483648 || signed_sum > 2147483647 {
				u64(1)
			} else {
				u64(0)
			}
		}
	}
	for x in [u64(0), 1, ~u64(0), u64(1) << 63, (u64(1) << 63) - 1] {
		for y in [u64(0), 1, ~u64(0), u64(1) << 63] {
			mut regs := []u64{len: ir.register_count}
			regs[x86.arm_x0 + 1] = x
			regs[x86.arm_x0 + 2] = y
			result := run_arm64_test([u32(0xeb020020)], &regs, &mem, x86.arm_x0)! // subs x0,x1,x2
			assert result.return_value == x - y
			assert result.registers[x86.arm_c] == if x >= y { u64(1) } else { u64(0) }
			assert result.registers[x86.arm_v] == if (i64(x) < 0) != (i64(y) < 0) && (i64(x - y) < 0) != (i64(x) < 0) {
				u64(1)
			} else {
				u64(0)
			}
		}
	}
}

fn test_arm64_carry_and_all_conditions() {
	mem := map[u64]u8{}
	for carry in [u64(0), 1] {
		mut regs := []u64{len: ir.register_count}
		regs[x86.arm_x0 + 1] = ~u64(0)
		regs[x86.arm_x0 + 2] = 0
		regs[x86.arm_c] = carry
		add := run_arm64_test([u32(0xba020020)], &regs, &mem, x86.arm_x0)!
		assert add.return_value == ~u64(0) + carry
		assert add.registers[x86.arm_c] == carry
		regs[x86.arm_x0 + 1] = 0
		sub := run_arm64_test([u32(0xfa020020)], &regs, &mem, x86.arm_x0)!
		assert sub.return_value == if carry == 1 { u64(0) } else { ~u64(0) }
		assert sub.registers[x86.arm_c] == carry
	}
	for flags in 0 .. 16 {
		mut regs := []u64{len: ir.register_count}
		regs[x86.arm_x0 + 1] = 19
		regs[x86.arm_x0 + 2] = 41
		for i in 0 .. 4 { regs[x86.arm_n + i] = u64((flags >> (3 - i)) & 1) }
		n := flags & 8 != 0
		z := flags & 4 != 0
		c := flags & 2 != 0
		v := flags & 1 != 0
		conditions := [z, !z, c, !c, n, !n, v, !v, c && !z, !c || z, n == v, n != v, !z && n == v,
			z || n != v, true, true]
		for cc, expected in conditions {
			result := run_arm64_test([u32(0x9a820020) | (u32(cc) << 12)], &regs, &mem, x86.arm_x0)!
			assert result.return_value == if expected { u64(19) } else { u64(41) }
		}
	}
}

fn test_arm64_bitfields_shifts_multiply_and_division() {
	mem := map[u64]u8{}
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_x0] = 0x1122334455667788
	regs[x86.arm_x0 + 1] = 0x0123456789abcdef
	regs[x86.arm_x0 + 2] = 0x13579bdf2468ace0
	mov := run_arm64_test([u32(0xd2c24680), 0xf2b579a0], &regs, &mem, x86.arm_x0)!
	assert mov.return_value == 0x00001234abcd0000
	ubfm := run_arm64_test([u32(0xd3485c20)], &regs, &mem, x86.arm_x0)!
	assert ubfm.return_value == 0xabcd
	sbfm := run_arm64_test([u32(0x93483c20)], &regs, &mem, x86.arm_x0)!
	assert sbfm.return_value == u64(i64(-51))
	sbfiz := run_arm64_test([u32(0x93781c20)], &regs, &mem, x86.arm_x0)!
	assert sbfiz.return_value == u64(i64(-17 * 256))
	bfm := run_arm64_test([u32(0xb3781c20)], &regs, &mem, x86.arm_x0)!
	assert bfm.return_value == 0x112233445566ef88
	extr := run_arm64_test([u32(0x93c23420)], &regs, &mem, x86.arm_x0)!
	assert extr.return_value == (regs[x86.arm_x0 + 2] >> 13) | (regs[x86.arm_x0 + 1] << 51)
	regs[x86.arm_x0 + 1] = 12
	regs[x86.arm_x0 + 2] = 0xffffffff
	extend := run_arm64_test([u32(0x8b22c820)], &regs, &mem, x86.arm_x0)!
	assert extend.return_value == 8
	regs[x86.arm_x0 + 1] = u64(0xffffffff)
	regs[x86.arm_x0 + 2] = 3
	regs[x86.arm_x0 + 3] = 10
	multiply := run_arm64_test([u32(0x9b220c20)], &regs, &mem, x86.arm_x0)!
	assert multiply.return_value == 7
	for x in [u64(0), 17, ~u64(0), u64(1) << 63] {
		for y in [u64(0), 1, 3, ~u64(0)] {
			regs[x86.arm_x0 + 1] = x
			regs[x86.arm_x0 + 2] = y
			div := run_arm64_test([u32(0x9ac20c20)], &regs, &mem, x86.arm_x0)!
			expected := if y == 0 {
				u64(0)
			} else if x == u64(1) << 63 && y == ~u64(0) {
				x
			} else {
				u64(i64(x) / i64(y))
			}
			assert div.return_value == expected
			udiv := run_arm64_test([u32(0x1ac20820)], &regs, &mem, x86.arm_x0)!
			assert udiv.return_value == if u32(y) == 0 { u64(0) } else { u64(u32(x) / u32(y)) }
		}
	}
}

fn test_arm64_load_store_pair_writeback_signed_index_and_vector_clearing() {
	mut mem := map[u64]u8{}
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_x0] = 0x0123456789abcdef
	regs[x86.arm_x0 + 1] = 0xfedcba9876543210
	regs[x86.arm_sp] = 0x3010
	paired := run_arm64_test([u32(0xa9bf07e0), 0xd2800000, 0xd2800001, 0xa8c107e0], &regs, &mem, x86.arm_x0)!
	assert paired.return_value == regs[x86.arm_x0]
	assert paired.registers[x86.arm_x0 + 1] == regs[x86.arm_x0 + 1]
	assert paired.registers[x86.arm_sp] == 0x3010
	assert paired.memory[0x3000] == 0xef
	assert paired.memory[0x300f] == 0xfe
	regs[x86.arm_x0 + 1] = 0x3008
	regs[x86.arm_x0 + 2] = 0xffffffff
	indexed := run_arm64_test([u32(0xf862d820)], &regs, &paired.memory, x86.arm_x0)!
	assert indexed.return_value == 0x0123456789abcdef
	mem[0x300a] = 0x80
	signed := run_arm64_test([u32(0x39800820)], &regs, &mem, x86.arm_x0)!
	assert signed.return_value == u64(i64(-128))
	regs[x86.arm_v0] = 0x1122334455667788
	regs[x86.arm_v0 + 1] = 0x99aabbccddeeff00
	regs[x86.arm_x0 + 1] = 0x2ff0
	stored := run_arm64_test([u32(0x3d800420)], &regs, &mem, x86.arm_v0)!
	regs[x86.arm_x0 + 1] = 0x3000
	loaded := run_arm64_test([u32(0xfd400020)], &regs, &stored.memory, x86.arm_v0)!
	assert loaded.return_value == 0x1122334455667788
	assert loaded.registers[x86.arm_v0 + 1] == 0
}

fn test_arm64_scalar_fp_fused_nan_zero_and_saturating_conversions() {
	mem := map[u64]u8{}
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_v0 + 2] = fbits.f64_bits(2.0)
	regs[x86.arm_v0 + 4] = fbits.f64_bits(3.0)
	regs[x86.arm_v0 + 6] = fbits.f64_bits(7.0)
	for index, word in [u32(0x1f420c20), 0x1f428c20, 0x1f620c20, 0x1f628c20] {
		result := run_arm64_test([word], &regs, &mem, x86.arm_v0)!
		assert result.return_value == fbits.f64_bits([f64(13), 1, -13, -1][index])
	}
	regs[x86.arm_v0 + 2] = 0
	regs[x86.arm_v0 + 4] = u64(1) << 63
	minimum := run_arm64_test([u32(0x1e625820)], &regs, &mem, x86.arm_v0)!
	assert minimum.return_value == u64(1) << 63
	regs[x86.arm_v0 + 2] = 0x7fc00123
	regs[x86.arm_v0 + 4] = u64(fbits.f32_bits(5.0))
	numeric := run_arm64_test([u32(0x1e226820)], &regs, &mem, x86.arm_v0)!
	assert numeric.return_value == u64(fbits.f32_bits(5.0))
	regs[x86.arm_v0 + 2] = 0x7f800123 // signaling NaN is quieted, not discarded.
	signal := run_arm64_test([u32(0x1e226820)], &regs, &mem, x86.arm_v0)!
	assert signal.return_value == 0x7fc00123
	for value in [u64(0), 1, 0x7fffffffffffffff, 0x8000000000000000, ~u64(0)] {
		regs[x86.arm_x0 + 1] = value
		converted := run_arm64_test([u32(0x9e230020)], &regs, &mem, x86.arm_v0)!
		assert converted.return_value == u64(fbits.f32_bits(f32(value)))
	}
	for index, value in [u64(0x7ff0000000000000), 0xfff0000000000000, 0x7ff8000000001234,
		fbits.f64_bits(-7.9), fbits.f64_bits(7.9)] {
		regs[x86.arm_v0 + 2] = value
		converted := run_arm64_test([u32(0x9e780020)], &regs, &mem, x86.arm_x0)!
		expected := [u64(0x7fffffffffffffff), 0x8000000000000000, 0, u64(i64(-7)), 7]
		assert converted.return_value == expected[index]
	}
	regs[x86.arm_v0 + 2] = u64(fbits.f32_bits(4294967296.0))
	unsigned := run_arm64_test([u32(0x1e390020)], &regs, &mem, x86.arm_x0)!
	assert unsigned.return_value == 0xffffffff
}

fn test_arm64_neon_lanes_copy_and_shift() {
	mem := map[u64]u8{}
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_v0 + 2] = 0x00000001ffffffff
	regs[x86.arm_v0 + 3] = 0x7fffffff80000000
	regs[x86.arm_v0 + 4] = 0x0000000200000001
	regs[x86.arm_v0 + 5] = 0x0000000100000002
	add := run_arm64_test([u32(0x4ea28420)], &regs, &mem, x86.arm_v0)!
	assert add.return_value == 0x0000000300000000
	assert add.registers[x86.arm_v0 + 1] == 0x8000000080000002
	regs[x86.arm_x0 + 1] = 0x12345678
	dup := run_arm64_test([u32(0x4e040c20)], &regs, &mem, x86.arm_v0)!
	assert dup.return_value == 0x1234567812345678
	assert dup.registers[x86.arm_v0 + 1] == dup.return_value
	insert := run_arm64_test([u32(0x4e141c20)], &regs, &mem, x86.arm_v0)!
	assert insert.registers[x86.arm_v0 + 1] == 0x12345678
	move := run_arm64_test([u32(0x4e183c20)], &regs, &mem, x86.arm_x0)!
	assert move.return_value == 0x7fffffff80000000
	regs[x86.arm_v0 + 2] = 0x8000000000000000
	sign := run_arm64_test([u32(0x4e0c2c20)], &regs, &mem, x86.arm_x0)!
	assert sign.return_value == 0xffffffff80000000
	regs[x86.arm_v0 + 2] = 0x0000008000000040
	regs[x86.arm_v0 + 3] = 0x0000002000000010
	shift := run_arm64_test([u32(0x6f3d0420)], &regs, &mem, x86.arm_v0)!
	assert shift.return_value == 0x0000001000000008
	assert shift.registers[x86.arm_v0 + 1] == 0x0000000400000002
	immediate := run_arm64_test([u32(0x4f000460)], &regs, &mem, x86.arm_v0)!
	assert immediate.return_value == 0x0000000300000003
	assert immediate.registers[x86.arm_v0 + 1] == immediate.return_value
}

fn test_arm64_unknown_effect_is_not_erased() {
	words := [u32(0xffffffff)]
	mut f := arm64_test_function(&words, x86.arm_x0)!
	assert f.effects.len == 1
	assert x86.arm_x0 in f.effects[0].writes
	assert x86.arm_sp in f.effects[0].writes
	assert x86.arm_v0 + 63 in f.effects[0].writes
	assert f.effects[0].reads_memory && f.effects[0].writes_memory
	ir.optimize(mut f)!
	assert f.insts.any(it.op == .unknown)
	assert ir.emit(&f).contains('__unknown(')
	regs := []u64{len: ir.register_count}
	mem := map[u64]u8{}
	if _ := ir.evaluate(&f, &regs, &mem, 10000) {
		assert false, 'unknown AArch64 semantics must not execute as a no-op'
	}
}

fn test_arm64_neon_permutations_tables_and_shift_boundaries() {
	mem := map[u64]u8{}
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_v0 + 2] = 0x0000000200000001
	regs[x86.arm_v0 + 3] = 0x0000000400000003
	regs[x86.arm_v0 + 4] = 0x0000000c0000000b
	regs[x86.arm_v0 + 5] = 0x0000000e0000000d
	words := [u32(0x4e823820), 0x4e827820, 0x4e821820, 0x4e825820, 0x4e822820, 0x4e826820]
	expected := [[u64(1), 11, 2, 12], [u64(3), 13, 4, 14], [u64(1), 3, 11, 13], [u64(2), 4, 12,
		14], [u64(1), 11, 3, 13], [u64(2), 12, 4, 14]]
	for i, word in words {
		result := run_arm64_test([word], &regs, &mem, x86.arm_v0)!
		assert result.return_value == expected[i][0] | (expected[i][1] << 32)
		assert result.registers[x86.arm_v0 + 1] == expected[i][2] | (expected[i][3] << 32)
	}
	regs[x86.arm_v0 + 2] = 0x0706050403020100
	regs[x86.arm_v0 + 3] = 0x0f0e0d0c0b0a0908
	for i, word in [u32(0x4e600820), 0x6e200820, 0x0e201820, 0x4e205820] {
		result := run_arm64_test([word], &regs, &mem, x86.arm_v0)!
		assert result.return_value == [u64(0x0100030205040706), 0x0405060700010203, 0x0607040502030001,
			0x0302020102010100][i]
	}
	regs[x86.arm_v0] = 0xaaaaaaaaaaaaaaaa
	regs[x86.arm_v0 + 4] = 0x07080904ff100f00
	regs[x86.arm_v0 + 5] = 0x0001020304050607
	table := run_arm64_test([u32(0x4e020020)], &regs, &mem, x86.arm_v0)!
	assert table.return_value == 0x0708090400000f00
	assert table.registers[x86.arm_v0 + 1] == 0x0001020304050607
	extended := run_arm64_test([u32(0x4e021020)], &regs, &mem, x86.arm_v0)!
	assert extended.return_value == 0x07080904aaaa0f00
	regs[x86.arm_v0 + 62] = 0x0706050403020100
	regs[x86.arm_v0 + 63] = 0x0f0e0d0c0b0a0908
	regs[x86.arm_v0] = 0x1716151413121110
	regs[x86.arm_v0 + 1] = 0x1f1e1d1c1b1a1918
	regs[x86.arm_v0 + 6] = 0x1f20100fff00010e
	regs[x86.arm_v0 + 7] = 0
	wrapped := run_arm64_test([u32(0x4e0323e2)], &regs, &mem, x86.arm_v0 + 4)!
	assert wrapped.return_value == 0x1f00100f0000010e
	sri := run_arm64_test([u32(0x6f404420)], &regs, &mem, x86.arm_v0)!
	assert sri.return_value == regs[x86.arm_v0]
	assert sri.registers[x86.arm_v0 + 1] == regs[x86.arm_v0 + 1]
	regs[x86.arm_v0 + 2] = 0xff807f0100fe82aa
	signed := run_arm64_test([u32(0x0f080420)], &regs, &mem, x86.arm_v0)!
	assert signed.return_value == 0xffff000000ffffff
	assert signed.registers[x86.arm_v0 + 1] == 0
	unsigned := run_arm64_test([u32(0x6f200420)], &regs, &mem, x86.arm_v0)!
	assert unsigned.return_value == 0
	assert unsigned.registers[x86.arm_v0 + 1] == 0
}

fn test_arm64_nzcv_register_and_ordered_barriers() {
	mem := map[u64]u8{}
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_x0 + 1] = 0xffffffffa7654321
	result := run_arm64_test([u32(0xd51b4201), 0xd53b4200], &regs, &mem, x86.arm_x0)!
	assert result.return_value == 0xa0000000
	assert result.registers[x86.arm_n] == 1
	assert result.registers[x86.arm_z] == 0
	assert result.registers[x86.arm_c] == 1
	assert result.registers[x86.arm_v] == 0
	barriers := [u32(0xd5033bbf), 0xd5033f9f, 0xd5033fdf, 0xd503203f]
	mut f := arm64_test_function(&barriers, x86.arm_x0)!
	assert f.effects.len == 0
	assert f.intrinsics.len == 4
	for intrinsic in f.intrinsics {
		assert !intrinsic.pure
	}
	ir.optimize(mut f)!
	assert f.insts.filter(it.op == .intrinsic).len == 4
}

fn test_arm64_calls_keep_import_slots_and_windows_register_convention() {
	img := image.Image{ arch: .aarch64, format: .pe, abi: .windows_arm64, imports: [image.Import{ name: 'puts', library: 'ucrtbase.dll', slot: 0x3000 }] }
	graph := discover.Function{
		address:      0x1000
		name:         'caller'
		instructions: [arm64.decode_word(0xd63f0200, 0x1000)!, arm64.decode_word(0xd65f03c0, 0x1004)!]
		blocks:       [discover.Block{
			address:      0x1000
			end_address:  0x1008
			instructions: [
				0,
				1,
			]
			end:          .ret
		}]
		calls:        [discover.Call{ caller: 0x1000, address: 0x1000, slot: 0x3000, indirect: true }]
	}
	program := discover.Program{}
	f := function(&img, &program, &graph)!
	ir.verify(&f)!
	assert f.abi == .windows_arm64
	assert f.calls.len == 1
	assert f.calls[0].slot == 0x3000
	assert f.calls[0].name == 'puts'
	assert f.calls[0].arg_regs[..8] == [134, 135, 136, 137, 138, 139, 140, 141]
	assert f.insts.any(it.op == .set_reg && it.reg == x86.arm_x0)
	assert f.insts.any(it.op == .set_reg && it.reg == x86.arm_x0 + 30)
	assert !f.insts.any(it.op == .set_reg && it.reg == x86.arm_sp)
	mut called := false
	for inst in f.insts {
		if inst.op == .call { called = true }
		if inst.op == .set_reg && inst.reg == x86.arm_x0 + 30 {
			assert !called
		}
	}
	assert x86.arm_x0 + 30 in f.calls[0].writes
}

fn test_arm64_hidden_result_pointer_is_observed_by_unknown_calls() {
	img := image.Image{ arch: .aarch64, format: .elf, abi: .aapcs64 }
	graph := discover.Function{
		address:      0x1000
		name:         'sret_caller'
		instructions: [arm64.decode_word(0xd2800548, 0x1000)!, arm64.decode_word(0xd63f0200, 0x1004)!,
			arm64.decode_word(0xd65f03c0, 0x1008)!]
		blocks:       [discover.Block{
			address:      0x1000
			end_address:  0x100c
			instructions: [
				0,
				1,
				2,
			]
			end:          .ret
		}]
	}
	program := discover.Program{}
	mut f := function(&img, &program, &graph)!
	assert f.calls.len == 1
	assert f.calls[0].arg_regs.last() == x86.arm_x0 + 8
	assert f.calls[0].args.len == 17
	ir.optimize(mut f)!
	ir.verify(&f)!
	value := f.resolve_value(f.calls[0].args.last())
	assert f.insts[value].op == .constant
	assert f.insts[value].imm == 42
	assert ir.candidate_argument_registers(.aapcs64).len == 16
}

fn test_arm64_discovered_loop_and_ret_preserve_stack_pointer() {
	words := [u32(0xaa1f03e2), 0xb4000080, 0x8b000042, 0xf1000400, 0x54ffffc1, 0xaa0203e0, 0xd65f03c0]
	mut code := []u8{}
	for word in words {
		for byte in 0 .. 4 { code << u8(word >> (byte * 8)) }
	}
	size := u64(code.len)
	img := image.Image{ data: code, arch: .aarch64, format: .elf, abi: .sysv, entry: 0x1000, mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size, readable: true, executable: true }] }
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	assert p.functions.len == 1
	original := function(&img, &p, &p.functions[0])!
	assert original.abi == .aapcs64
	mut optimized := original.clone()
	ir.optimize(mut optimized)!
	ast := ir.lower_ast(&optimized)!
	mem := map[u64]u8{}
	for n in 0 .. 65 {
		mut regs := []u64{len: ir.register_count}
		regs[x86.arm_x0] = u64(n)
		regs[x86.arm_sp] = 0x4000
		a := ir.evaluate(&original, &regs, &mem, 100000)!
		b := ir.evaluate(&optimized, &regs, &mem, 100000)!
		c := ir.evaluate_ast(&ast, &regs, &mem, 100000)!
		assert a.return_value == u64(n * (n + 1) / 2)
		assert b.return_value == a.return_value
		assert c.return_value == a.return_value
		assert a.registers[x86.arm_sp] == 0x4000
		assert b.registers[x86.arm_sp] == 0x4000
	}
}

fn test_arm64_lse_atomic_values_and_access_width() {
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_x0 + 4] = 0x8000
	regs[x86.arm_x0 + 2] = 0xaaaa0000ff
	mut mem := {
		u64(0x8000): u8(0xff)
		0x8001:      0x43
		0x8002:      0
		0x8003:      0
	}
	add := run_arm64_test([u32(0xb8e20083)], &regs, &mem, x86.arm_x0 + 3)!
	assert add.return_value == 0x43ff
	assert add.memory[0x8000] == 0xfe && add.memory[0x8001] == 0x44

	regs[x86.arm_x0 + 3] = 0x123498
	for expected in [u64(0xff), 0xfc] {
		regs[x86.arm_x0 + 2] = 0xface000000 | expected
		cas := run_arm64_test([u32(0x08e2fc83)], &regs, &mem, x86.arm_x0 + 2)!
		assert cas.return_value == 0xff
		assert cas.memory[0x8000] == (if expected == 0xff { u8(0x98) } else { u8(0xff) })
		assert cas.memory[0x8001] == 0x43 && cas.registers[x86.arm_x0 + 3] == 0x123498
	}
	regs[x86.arm_x0 + 2] = 0xffb0
	minimum := run_arm64_test([u32(0x78e2509f)], &regs, &mem, x86.arm_x0 + 2)!
	assert minimum.memory[0x8000] == 0xb0 && minimum.memory[0x8001] == 0xff
	assert minimum.return_value == 0xffb0

	// The old memory value replaces the base register only after the store.
	regs[x86.arm_x0 + 2] = 9
	swap := run_arm64_test([u32(0xb8228084)], &regs, &mem, x86.arm_x0 + 4)!
	assert swap.return_value == 0x43ff && swap.memory[0x8000] == 9
	regs[x86.arm_x0 + 4] = 0x8001
	f := arm64_test_function(&[u32(0xb8e20083)], x86.arm_x0 + 3)!
	if _ := ir.evaluate(&f, &regs, &mem, 1000) {
		assert false, 'misaligned word atomic must trap'
	} else {
		assert err.msg().contains('explicit trap')
	}
}

fn test_arm64_neon_reductions_preserve_signedness_and_clear_upper_lanes() {
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_v0] = ~u64(0)
	regs[x86.arm_v0 + 1] = ~u64(0)
	regs[x86.arm_v0 + 2] = 0x01ff7f80fe010102
	regs[x86.arm_v0 + 3] = 0x7f
	mem := map[u64]u8{}
	for word, expected in {
		u32(0x0e31b820): u64(1)
		0x4e303820:      128
		0x4e30a820:      127
		0x2e31a820:      1
		0x6eb03820:      0x100008101
	} {
		result := run_arm64_test([word], &regs, &mem, x86.arm_v0)!
		assert result.return_value == expected, '0x${word:x}'
		assert result.registers[x86.arm_v0 + 1] == 0
	}
}
