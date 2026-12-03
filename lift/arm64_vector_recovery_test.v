// vtest vflags: -ownership
module lift

import arm64
import ir
import os
import strconv
import x86

fn recovered_vector_function(word u32, result_lane int) !ir.Function {
	ins := arm64.decode_word(word, 0x1000)!
	assert !ins.arm_unknown, '0x${word:08x}'
	mut f := ir.new_function('simd_${word:08x}_${result_lane}', 0x1000, .aapcs64)
	block := f.add_block(0x1000)
	assert lift_arm64_instruction(mut f, block, &ins), ins.text
	value := read_root(mut f, block, x86.arm_v0 + result_lane, 64, 0x1000)
	f.set_term(block, ir.Term{ kind: .ret, value: value })
	ir.verify(&f)!
	return f
}

fn test_vector_recovery_widths_aliasing_and_scalar_zero_extension() {
	// Independent scalar examples remain executable on every build host.
	for word, expected in {
		u32(0x5e180400): [u64(0x800000007fffffff), u64(0)]
		0x2f08a400:      [u64(0x00cc00dd00ee00ff), u64(0x0088009900aa00bb)]
		0x0f08a400:      [u64(0xffccffddffeeffff), u64(0xff88ff99ffaaffbb)]
		0x6f20a400:      [u64(0x000000007fffffff), u64(0x0000000080000000)]
		0x4f20a400:      [u64(0x000000007fffffff), u64(0xffffffff80000000)]
		0x4eb1b800:      [u64(0x557799b9), u64(0)]
	} {
		mut regs := []u64{len: ir.register_count}
		regs[x86.arm_v0] = 0x8899aabbccddeeff
		regs[x86.arm_v0 + 1] = 0x800000007fffffff
		for lane in 0 .. 2 {
			mut f := recovered_vector_function(word, lane)!
			before := ir.evaluate(&f, &regs, &map[u64]u8{}, 10000)!
			assert before.return_value == expected[lane], '0x${word:08x}: ${before.return_value:x}'
			ir.optimize(mut f)!
			optimized := ir.evaluate(&f, &regs, &map[u64]u8{}, 10000)!
			assert optimized.return_value == expected[lane]
			ast := ir.lower_ast(&f)!
			assert ir.evaluate_ast(&ast, &regs, &map[u64]u8{}, 10000)!.return_value == expected[lane]
		}
	}
}

fn vector_recovery_c_header() string {
	mut code := ir.prelude() + '\n#include <stdio.h>\nstatic uint64_t inputs[${ir.register_count}];\nuint64_t __entry_register(const char *name) {\n'
	for reg in 0 .. ir.register_count {
		code += 'if(strcmp(name,"${ir.register_name(reg)}")==0) return inputs[${reg}];\n'
	}
	return code + 'abort();\n}\n'
}

fn execute_vector_recovery_c(code string, suffix string) ! {
	dir := os.join_path(os.vtmp_dir(), 'decomp_simd_${suffix}_${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'check.c')
	os.write_file(source, code)!
	for level in ['-O0', '-O2'] {
		binary := os.join_path(dir, 'check_${level[1..]}')
		compiled := os.exec(['cc', '-std=c11', level, '-Werror', '-Wfatal-errors', source.clone(),
			'-lm', '-o', binary.clone()])
		assert compiled.exit_code == 0, compiled.output
		run := os.exec([binary])
		assert run.exit_code == 0, run.output
	}
}

fn test_eor3_three_inputs_aliasing_and_unchanged_state() {
	// The encodings are independently assembled by LLVM; expected values use
	// scalar XOR without any decompiler or shared intrinsic implementation.
	words := [u32(0xce001060), 0xce020c20, 0xce010800, 0xce000820, 0xce020020, 0xce010820, 0xce020820,
		0xce000000]
	mut regs := []u64{len: ir.register_count, init: u64(index) * 0x0102030405060709}
	regs[x86.arm_v0] = 0x8000000000000001
	regs[x86.arm_v0 + 1] = 0x0123456789abcdef
	mut code := vector_recovery_c_header()
	mut checks := []string{}
	for word in words {
		n := x86.arm_v0 + 2 * int((word >> 5) & 31)
		m := x86.arm_v0 + 2 * int((word >> 16) & 31)
		a := x86.arm_v0 + 2 * int((word >> 10) & 31)
		mut expected := regs.clone()
		for lane in 0 .. 2 {
			expected[x86.arm_v0 + lane] = regs[n + lane] ^ regs[m + lane] ^ regs[a + lane]
		}
		for lane in 0 .. 2 {
			before := recovered_vector_function(word, lane)!
			mut after := before.clone()
			ir.optimize(mut after)!
			ast := ir.lower_ast(&after)!
			for function in [&before, &after] {
				result := ir.evaluate(function, &regs, &map[u64]u8{}, 10000)!
				assert result.return_value == expected[x86.arm_v0 + lane]
				assert result.registers == expected, 'EOR3 changed unrelated state: 0x${word:x}'
				assert result.memory.len == 0 && result.stores.len == 0
			}
			interpreted := ir.evaluate_ast(&ast, &regs, &map[u64]u8{}, 10000)!
			assert interpreted.return_value == expected[x86.arm_v0 + lane]
			assert interpreted.registers == expected
			code += ir.emit(&after)
			mut args := []string{}
			for reg in after.params { args << 'inputs[${reg}]' }
			checks << 'if(${after.name}(${args.join(', ')})!=UINT64_C(0x${expected[x86.arm_v0 + lane]:x})) return 1;'
		}
	}
	code += '\nint main(void) {\n'
	for reg, value in regs { code += 'inputs[${reg}]=UINT64_C(0x${value:x});\n' }
	code += checks.join('\n') + '\nreturn 0;\n}\n'
	execute_vector_recovery_c(code, 'eor3')!
	// A failed dispatch must not leave speculative source reads in the IR.
	for invalid in 0 .. 3 {
		base := arm64.decode_word(0xce020c20, 0x1000)!
		mut operands := base.operands.clone()
		if invalid == 1 { operands[3] = x86.Operand{ ...operands[3], width: 64 } }
		ins := x86.Instruction{
			...base
			visible_count: if invalid == 0 { 3 } else { 4 }
			word:          if invalid == 2 { base.word | 0x00008000 } else { base.word }
			operands:      operands
		}
		mut f := ir.new_function('invalid_eor3', 0x1000, .aapcs64)
		block := f.add_block(0x1000)
		assert !lift_arm64_vector(mut f, block, &ins)
		assert f.insts.len == 0
	}
}

fn vector_recovery_native_cases() ![]string {
	provided := os.getenv('DECOMP_ARM64_VECTOR_CASES')
	if provided.len > 0 { return os.read_lines(provided) }
	$if arm64 && linux {
		source := os.join_path(@VMODROOT, 'lift', 'testdata', 'arm64_vector_recovery.c')
		binary := os.join_path(os.vtmp_dir(), 'decomp_simd_native_${os.getpid()}')
		defer { os.rm(binary) or {} }
		compiled := os.exec(['cc', '-O2', source, '-o', binary.clone()])
		assert compiled.exit_code == 0, compiled.output
		run := os.exec([binary])
		assert run.exit_code == 0, run.output
		return run.output.split_into_lines()
	} $else {
		eprintln('SKIP SIMD native CPU oracle: requires ARM64 Linux or independently executed DECOMP_ARM64_VECTOR_CASES')
		return []string{}
	}
}

fn test_vector_recovery_against_independent_arm_execution_and_emitted_c() {
	lines := vector_recovery_native_cases()!
	if lines.len == 0 { return }
	assert lines.len in [118 * 16, 126 * 16]
	if lines.len == 118 * 16 {
		eprintln('SKIP 128 EOR3 native CPU cases: FEAT_SHA3 unavailable in supplied or local oracle')
	}
	mut code := vector_recovery_c_header()
	mut checks := []string{}
	for start := 0; start < lines.len; start += 16 {
		word := u32(strconv.parse_uint(lines[start].fields()[0], 16, 32)!)
		for lane in 0 .. 2 {
			before := recovered_vector_function(word, lane)!
			mut after := before.clone()
			ir.optimize(mut after)!
			ast := ir.lower_ast(&after)!
			code += ir.emit(&after)
			mut args := []string{}
			for reg in after.params { args << 'inputs[${reg}]' }
			for line in lines[start..start + 16] {
				parts := line.fields()
				assert parts.len == 13
				assert u32(strconv.parse_uint(parts[0], 16, 32)!) == word
				mut values := []u64{}
				for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
				mut regs := []u64{len: ir.register_count}
				for input in 0 .. 10 { regs[x86.arm_v0 + input] = values[input] }
				for function in [&before, &after] {
					result := ir.evaluate(function, &regs, &map[u64]u8{}, 10000)!
					assert result.return_value == values[10 + lane], '${line}: limb ${lane} got ${result.return_value:x}'
				}
				assert ir.evaluate_ast(&ast, &regs, &map[u64]u8{}, 10000)!.return_value == values[10 + lane], line
				mut setup := ''
				for input in 0 .. 10 {
					setup += 'inputs[${x86.arm_v0 + input}]=UINT64_C(0x${values[input]:x});'
				}
				checks << '{ ${setup} if(${after.name}(${args.join(', ')})!=UINT64_C(0x${values[10 + lane]:x})) { fprintf(stderr,"0x${word:08x} limb ${lane} failed\\n"); return 1; } }'
			}
		}
	}
	code += '\nint main(void) {\n' + checks.join('\n') + '\nreturn 0;\n}\n'
	execute_vector_recovery_c(code, 'native')!
}
