// SPDX-License-Identifier: MIT
// Raw-bit AArch64 contracts with FPCR.AH=DN=FZ=0 and round-to-nearest.
module lift

import analysis
import arm64
import ir
import os
import x86

struct Arm64NanCase {
	name     string
	word     u32
	inputs   [6]u64
	expected [2]u64
	vector   bool
}

fn arm64_nan_scalar(name string, word u32, a u64, b u64, c u64, expected u64) Arm64NanCase {
	return Arm64NanCase{
		name:     name
		word:     word
		inputs:   [a, 0, b, 0, c, 0]!
		expected: [expected, 0]!
	}
}

fn arm64_nan_cases() []Arm64NanCase {
	mut cases := []Arm64NanCase{}
	for width in [32, 64] {
		type_bit := if width == 64 { u32(0x00400000) } else { u32(0) }
		one := if width == 32 { u64(0x3f800000) } else { u64(0x3ff0000000000000) }
		inf := if width == 32 { u64(0x7f800000) } else { u64(0x7ff0000000000000) }
		quiet := if width == 32 { u64(0x00400000) } else { u64(0x0008000000000000) }
		sign := u64(1) << (width - 1)
		default_nan := inf | quiet
		qa := default_nan | 0x111
		qb := default_nan | sign | 0x222
		qc := default_nan | sign | 0x333
		sa := inf | sign | 0x111
		sb := inf | 0x222
		sc := inf | sign | 0x333
		cases << arm64_nan_scalar('fadd invalid ${width}', 0x1e222820 | type_bit, inf, inf | sign, 0, default_nan)
		cases << arm64_nan_scalar('fsub invalid ${width}', 0x1e223820 | type_bit, inf, inf, 0, default_nan)
		cases << arm64_nan_scalar('fmul invalid ${width}', 0x1e220820 | type_bit, sign, inf, 0, default_nan)
		cases << arm64_nan_scalar('fdiv invalid ${width}', 0x1e221820 | type_bit, 0, 0, 0, default_nan)
		cases << arm64_nan_scalar('fsqrt invalid ${width}', 0x1e21c020 | type_bit, one | sign, 0, 0, default_nan)
		cases << arm64_nan_scalar('fnmul negates default ${width}', 0x1e228820 | type_bit, 0, inf, 0, default_nan | sign)
		cases << arm64_nan_scalar('fdiv finite ${width}', 0x1e221820 | type_bit, one, one, 0, one)
		cases << arm64_nan_scalar('fmul negative zero ${width}', 0x1e220820 | type_bit, sign, one, 0, sign)
		cases << arm64_nan_scalar('fsqrt negative zero ${width}', 0x1e21c020 | type_bit, sign, 0, 0, sign)
		cases << arm64_nan_scalar('fsqrt quiet payload ${width}', 0x1e21c020 | type_bit, qb, 0, 0, qb)
		cases << arm64_nan_scalar('fsqrt signaling payload ${width}', 0x1e21c020 | type_bit, sa, 0, 0, sa | quiet)
		for word in [u32(0x1e222820), 0x1e223820, 0x1e220820, 0x1e221820] {
			cases << arm64_nan_scalar('binary signaling rhs ${word:x}/${width}', word | type_bit, qa, sb, 0, sb | quiet)
			cases << arm64_nan_scalar('binary signaling lhs ${word:x}/${width}', word | type_bit, sa, qb, 0, sa | quiet)
			cases << arm64_nan_scalar('binary quiet lhs ${word:x}/${width}', word | type_bit, qa, qb, 0, qa)
			cases << arm64_nan_scalar('binary finite lhs quiet rhs ${word:x}/${width}', word | type_bit, one, qb, 0, qb)
			cases << arm64_nan_scalar('binary two signals ${word:x}/${width}', word | type_bit, sa, sb, 0, sa | quiet)
		}
		cases << arm64_nan_scalar('fnmul negates quiet payload ${width}', 0x1e228820 | type_bit, qa, sb, 0, (sb | quiet) ^ sign)
		for index, word in [u32(0x1f020c20), 0x1f028c20, 0x1f220c20, 0x1f228c20] {
			negate_a := index in [1, 2]
			negate_c := index in [2, 3]
			selected_a := (sa | quiet) ^ if negate_a { sign } else { u64(0) }
			selected_c := qc ^ if negate_c { sign } else { u64(0) }
			selected_sc := (sc | quiet) ^ if negate_c { sign } else { u64(0) }
			cases << arm64_nan_scalar('fma invalid ${index}/${width}', word | type_bit, 0, inf, one, default_nan)
			cases << arm64_nan_scalar('fma quiet addend first ${index}/${width}', word | type_bit, qa, qb, qc, selected_c)
			cases << arm64_nan_scalar('fma signaling multiplicand ${index}/${width}', word | type_bit, sa, qb, qc, selected_a)
			cases << arm64_nan_scalar('fma signaling addend first ${index}/${width}', word | type_bit, sa, sb, sc, selected_sc)
			cases << arm64_nan_scalar('fma quiet addend invalid product ${index}/${width}', word | type_bit, 0, inf, qc, default_nan)
			cases << arm64_nan_scalar('fma quiet addend reversed invalid product ${index}/${width}', word | type_bit, inf, 0, qc, default_nan)
			cases << arm64_nan_scalar('fma signaling addend invalid product ${index}/${width}', word | type_bit, 0, inf, sc, selected_sc)
		}
	}
	for word in [u32(0x4e22d420), 0x4ea2d420, 0x6e22dc20, 0x6e22fc20] {
		// Every lane has two NaNs; signaling NaNs precede quiet NaNs independently.
		cases << Arm64NanCase{
			name:     'NEON 4s payload ${word:x}'
			word:     word
			inputs:   [u64(0x7fc00111ffc00111), 0xff8001117f800111, 0xff8002227f800222,
				0x7fc00222ffc00222, 0, 0]!
			expected: [u64(0xffc002227fc00222), 0xffc001117fc00111]!
			vector:   true
		}
		cases << Arm64NanCase{
			name:     'NEON 2s payload ${word:x}'
			word:     word & ~u32(0x40000000)
			inputs:   [u64(0x7fc00111ffc00111), ~u64(0), 0xff8002227f800222, ~u64(0), 0, 0]!
			expected: [u64(0xffc002227fc00222), 0]!
			vector:   true
		}
		cases << Arm64NanCase{
			name:     'NEON 2d payload ${word:x}'
			word:     word | 0x00400000
			inputs:   [u64(0x7ff8000000000111), 0xfff0000000000111, 0xfff0000000000222,
				0x7ff8000000000222, 0, 0]!
			expected: [u64(0xfff8000000000222), 0xfff8000000000111]!
			vector:   true
		}
	}
	for width in [32, 64] {
		type_bit := if width == 64 { u32(0x00400000) } else { u32(0) }
		nan := if width == 32 { u64(0x7fc000007fc00000) } else { u64(0x7ff8000000000000) }
		inf := if width == 32 { u64(0x7f8000007f800000) } else { u64(0x7ff0000000000000) }
		negative_inf := if width == 32 { u64(0xff800000ff800000) } else { u64(0xfff0000000000000) }
		for index, word in [u32(0x4e22d420), 0x4ea2d420, 0x6e22dc20, 0x6e22fc20] {
			a := if index == 3 { u64(0) } else { inf }
			b := if index == 0 {
				negative_inf
			} else if index == 1 {
				inf
			} else {
				u64(0)
			}
			cases << Arm64NanCase{
				name:     'NEON invalid ${word:x}/${width}'
				word:     word | type_bit
				inputs:   [a, a, b, b, 0, 0]!
				expected: [nan, nan]!
				vector:   true
			}
		}
	}
	return cases
}

fn arm64_nan_function(word u32, half int) !ir.Function {
	mut f := ir.new_function('arm64_nan_${word:x}_${half}', 0x1000, .aapcs64)
	block := f.add_block(0x1000)
	ins := arm64.decode_word(word, 0x1000)!
	assert lift_arm64_instruction(mut f, block, &ins), 'unlifted ${word:x}: ${ins.mnemonic}'
	assert f.effects.len == 0
	value := read_root(mut f, block, x86.arm_v0 + half, 64, 0x1004)
	f.set_term(block, ir.Term{ kind: .ret, value: value })
	f.params = [x86.arm_v0 + 2, x86.arm_v0 + 3, x86.arm_v0 + 4, x86.arm_v0 + 5, x86.arm_v0 + 6,
		x86.arm_v0 + 7]
	ir.verify(&f)!
	return f
}

fn test_arm64_float_nan_bits_survive_ir_optimization_and_ast() {
	memory := map[u64]u8{}
	for case in arm64_nan_cases() {
		mut registers := []u64{len: ir.register_count}
		for i, value in case.inputs { registers[x86.arm_v0 + 2 + i] = value }
		mut f := arm64_nan_function(case.word, 0)!
		before := ir.evaluate(&f, &registers, &memory, 100000)!
		assert before.return_value == case.expected[0], '${case.name}: expected 0x${case.expected[0]:x}, got 0x${before.return_value:x}'
		assert before.registers[x86.arm_v0 + 1] == case.expected[1], case.name
		ir.optimize(mut f)!
		ir.verify(&f)!
		after := ir.evaluate(&f, &registers, &memory, 100000)!
		assert after.return_value == case.expected[0], case.name
		assert after.registers[x86.arm_v0 + 1] == case.expected[1], case.name
		ast := ir.lower_ast(&f)!
		ir.check_ast(&ast)!
		statement := ir.evaluate_ast(&ast, &registers, &memory, 100000)!
		assert statement.return_value == case.expected[0], case.name
		assert statement.registers[x86.arm_v0 + 1] == case.expected[1], case.name
	}
}

fn arm64_nan_check_emitted_c(vector_only bool) ! {
	dir := os.join_path(os.vtmp_dir(), 'arm64-float-nan-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	mut code := ir.prelude() + '\n#include <stdio.h>\nstatic uint64_t arm_nan_inputs[6];\nuint64_t __entry_register(const char *name) {\n'
	for i in 0 .. 6 {
		code += '    if (strcmp(name, "${ir.register_name(x86.arm_v0 + 2 + i)}") == 0) return arm_nan_inputs[${i}];\n'
	}
	// All other machine registers have the same zero initialization as the IR fixture.
	code += '    return 0;\n}\n'
	mut seen := map[string]bool{}
	mut checks := []string{}
	for case in arm64_nan_cases() {
		if case.vector != vector_only { continue }
		for half in 0 .. if case.vector { 2 } else { 1 } {
			mut f := arm64_nan_function(case.word, half)!
			ir.optimize(mut f)!
			name := f.name.clone()
			if name !in seen {
				code += ir.emit(&f)
				seen[name.clone()] = true
			}
			mut args := []string{}
			for reg in f.params {
				assert reg >= x86.arm_v0 + 2 && reg < x86.arm_v0 + 8
				value := case.inputs[reg - x86.arm_v0 - 2]
				args << 'UINT64_C(0x${value:x})'
			}
			mut inputs := []string{}
			for i, value in case.inputs {
				inputs << 'arm_nan_inputs[${i}] = UINT64_C(0x${value:x});'
			}
			checks << '    { ${inputs.join(' ')} uint64_t got = ${name}(${args.join(', ')}); if (got != UINT64_C(0x${case.expected[half]:x})) { fprintf(stderr, "${case.name} half ${half}: got 0x%llx\\n", (unsigned long long)got); return 1; } }'
		}
	}
	code += '\nint main(void) {\n' + checks.join('\n') + '\n    return 0;\n}\n'
	source := os.join_path(dir, 'check.c')
	binary_path := os.join_path(dir, 'check')
	os.write_file(source, code)!
	cc := os.getenv_opt('CC') or { 'cc' }
	compiled := os.exec([cc, '-std=c11', '-O2', '-ffp-contract=off', '-Werror', source.clone(),
		'-lm', '-o', binary_path.clone()])
	assert compiled.exit_code == 0, compiled.output
	run := os.exec([binary_path])
	assert run.exit_code == 0, run.output
}

fn test_arm64_float_nan_emitted_c_uses_guest_bit_patterns() {
	arm64_nan_check_emitted_c(false)!
}

fn test_arm64_neon_nan_emitted_c_preserves_each_lane() {
	arm64_nan_check_emitted_c(true)!
}

fn test_arm64_normalized_float_result_retains_interface_evidence() {
	for word in [u32(0x1e222820), 0x1e621820, 0x1e21c020, 0x1e628820, 0x1f420c20] {
		mut f := arm64_nan_function(word, 0)!
		// A computed integer result competes with the scalar floating result.
		integer := read_root(mut f, 0, x86.arm_x0 + 1, 64, 0x1004)
		one := constant(mut f, 0, 1, 64, 0x1004)
		set_root(mut f, 0, x86.arm_x0, binary(mut f, 0, .add, integer, one, 64, 0x1004), 64, 0x1004)
		mut frame := analysis.analyze_stack(mut f, &analysis.StackContext{})!
		ir.optimize(mut f)!
		analysis.refresh_frame(&f, mut frame)!
		assert analysis.float_at_every_exit(&f, x86.arm_v0), 'lost float result at ${word:x}'
		facts := analysis.analyze_interface(mut f, &frame, &analysis.InterfaceContext{})!
		assert facts.interface.check == '', facts.interface.check
		assert facts.interface.result.shape.kind == .value
		assert facts.interface.result.shape.reg == x86.arm_v0, '${word:x}: ${facts.interface.result}'
	}
}
