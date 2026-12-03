// vtest vflags: -ownership
module lift

import encoding.hex
import ir
import os
import strconv
import x86

fn x87_fixture(encoded string, result_root int) !ir.Function {
	bytes := hex.decode(encoded)!
	ins := x86.decode(&bytes, 0x1000)!
	mut f := ir.new_function('x87_fixture', 0x1000, .sysv)
	block := f.add_block(0x1000)
	assert lift_x87(mut f, block, &ins), ins.text
	result := read_root(mut f, block, result_root, ir.register_bits(result_root), 0x1000)
	f.result_bits = ir.register_bits(result_root)
	f.set_term(block, ir.Term{ kind: .ret, value: result })
	ir.verify(&f)!
	return f
}

fn test_x87_retains_extended_precision_and_control_word_rounding() {
	mut regs := []u64{len: ir.register_count}
	regs[x86.root_fpcw] = 0x37f
	regs[x86.root_fptw] = 0xfff0
	regs[x86.root_fpr0] = 0x8000000000000000
	regs[x86.root_fpr0h] = 0x3fff // 1
	regs[x86.root_fpr0 + 1] = 0x8000000000000000
	regs[x86.root_fpr0h + 1] = 0x3fc3 // 2^-60
	memory := map[u64]u8{}
	mut f := x87_fixture('d8c1', x86.root_fpr0)!
	full := ir.evaluate(&f, &regs, &memory, 100000)!
	assert full.return_value == 0x8000000000000008
	ir.optimize(mut f)!
	optimized := ir.evaluate(&f, &regs, &memory, 100000)!
	assert optimized.return_value == full.return_value
	regs[x86.root_fpcw] = 0x27f // 53-bit significand, round to nearest.
	narrow := ir.evaluate(&f, &regs, &memory, 100000)!
	assert narrow.return_value == 0x8000000000000000
	assert narrow.registers[x86.root_fpsw] & 0x20 != 0
	regs[x86.root_fpcw] = 0xa7f // 53-bit significand, round toward +infinity.
	up := ir.evaluate(&f, &regs, &memory, 100000)!
	assert up.return_value == 0x8000000000000800
	assert up.registers[x86.root_fpsw] & 0x220 == 0x220
	// Intel SDM and AMD APM specify C1=0 for FCOMI. Native AMD qualification
	// below reports processors that preserve a prior C1 instead.
	regs[x86.root_fpsw] = 0x200
	compare := x87_fixture('dbf1', x86.root_fpsw)!
	flags := ir.evaluate(&compare, &regs, &memory, 100000)!
	assert flags.return_value & 0x200 == 0
}

fn test_x87_unmasked_exception_fails_before_destination_or_store() {
	mut regs := []u64{len: ir.register_count}
	regs[x86.root_fpcw] = 0x37b // Divide-by-zero exception unmasked.
	regs[x86.root_fptw] = 0xfff4
	regs[x86.root_fpr0] = 0x8000000000000000
	regs[x86.root_fpr0h] = 0x3fff
	memory := map[u64]u8{}
	f := x87_fixture('d8f1', x86.root_fpsw)!
	if _ := ir.evaluate(&f, &regs, &memory, 100000) {
		assert false
	} else {
		assert err.msg().contains('explicit trap')
	}
	regs[x86.root_fpcw] = 0x37e // Invalid-operation exception unmasked.
	regs[x86.root_fptw] = 0xffff
	regs[7] = 0x4000
	store := x87_fixture('dd1f', x86.root_fpsw)!
	if _ := ir.evaluate(&store, &regs, &memory, 100000) {
		assert false
	} else {
		assert err.msg().contains('explicit trap')
	}
}

fn x87_native_difference(result &ir.EvalResult, values &[]u64) string {
	for index, root in [x86.root_fpcw, x86.root_fpsw, x86.root_fptw] {
		mask := if root == x86.root_fpsw { values[0] } else { u64(0xffff) }
		if result.registers[root] & mask != values[28 + index] & mask {
			return '${ir.register_name(root)} got ${result.registers[root]:x}, expected ${values[28 + index]:x}'
		}
	}
	for index in 0 .. 8 {
		if result.registers[x86.root_fpr0 + index] != values[31 + 2 * index] {
			return 'R${index} significand got ${result.registers[x86.root_fpr0 + index]:x}, expected ${values[31 + 2 * index]:x}'
		}
		if result.registers[x86.root_fpr0h + index] != values[32 + 2 * index] {
			return 'R${index} sign/exponent got ${result.registers[x86.root_fpr0h + index]:x}, expected ${values[32 + 2 * index]:x}'
		}
	}
	for lane in 0 .. 8 {
		for byte in 0 .. 8 {
			got := result.memory[u64(0x4000 + lane * 8 + byte)]
			expected := u8(values[47 + lane] >> (8 * byte))
			if got != expected {
				return 'memory ${lane * 8 + byte} got ${got:x}, expected ${expected:x}'
			}
		}
	}
	if result.registers[0] != values[55] {
		return 'RAX got ${result.registers[0]:x}, expected ${values[55]:x}'
	}
	for index, bit in [0, 2, 4, 6, 7, 11] {
		if result.registers[16 + index] != (values[56] >> bit) & 1 {
			return 'flag ${bit} got ${result.registers[16 + index]}, expected ${(values[56] >> bit) & 1}'
		}
	}
	return ''
}

fn test_x87_instructions_match_independent_native_cpu_state() {
	$if amd64 && !windows {
		source := os.join_path(@VMODROOT, 'lift', 'testdata', 'x87_native.c')
		path := os.join_path(os.vtmp_dir(), 'decomp_x87_${os.getpid()}')
		defer { os.rm(path) or {} }
		compiled := os.exec(['cc', '-O2', '-mno-red-zone', source, '-o', path.clone()])
		assert compiled.exit_code == 0, compiled.output
		run := os.exec([path.clone()])
		assert run.exit_code == 0, run.output
		for line in run.output.split_into_lines() {
			if line.starts_with('QUALIFIED ') { eprintln(line) }
		}
		lines := run.output.split_into_lines().filter(it.len > 0 && !it.starts_with('QUALIFIED '))
		mut encodings := []string{}
		mut differences := map[string]string{}
		for line in lines {
			encoded := line.all_before(' ')
			if encoded !in encodings { encodings << encoded }
		}
		for encoded in encodings {
			before := x87_fixture(encoded.clone(), x86.root_fpsw)!
			mut after := before.clone()
			ir.optimize(mut after)!
			ir.verify(&after)!
			ast := ir.lower_ast(&after)!
			ir.check_ast(&ast)!
			for line in lines {
				if !line.starts_with(encoded + ' ') { continue }
				parts := line.fields()
				assert parts.len == 58
				mut values := []u64{}
				for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
				mut regs := []u64{len: ir.register_count}
				regs[0] = 0x1122334455667788
				regs[7] = 0x4000
				for index, root in [x86.root_fpcw, x86.root_fpsw, x86.root_fptw] {
					regs[root] = values[1 + index]
				}
				for index in 0 .. 8 {
					regs[x86.root_fpr0 + index] = values[4 + 2 * index]
					regs[x86.root_fpr0h + index] = values[5 + 2 * index]
				}
				mut memory := map[u64]u8{}
				for lane in 0 .. 8 {
					for byte in 0 .. 8 {
						memory[u64(0x4000 + lane * 8 + byte)] = u8(values[20 + lane] >> (8 * byte))
					}
				}
				for function in [&before, &after] {
					result := ir.evaluate(function, &regs, &memory, 100000)!
					difference := x87_native_difference(&result, &values)
					key := '${encoded} ${difference.all_before(' got')}'
					if difference.len > 0 && key !in differences {
						differences[key] = '${encoded}: ${difference}; input ${parts[..29].join(' ')}'
					}
				}
				statement := ir.evaluate_ast(&ast, &regs, &memory, 100000)!
				if statement.return_value & values[0] != values[29] & values[0] {
					differences['${encoded} AST status'] = '${encoded}: AST status got ${statement.return_value:x}, expected ${values[29]:x}'
				}
				for lane in 0 .. 8 {
					for byte in 0 .. 8 {
						if statement.memory[u64(0x4000 + lane * 8 + byte)] != u8(values[47 + lane] >> (8 * byte)) {
							differences['${encoded} AST memory'] = '${encoded}: AST memory differs at ${lane * 8 + byte}'
						}
					}
				}
			}
		}
		assert lines.len == 105 * 24
		assert differences.len == 0, differences.values().join('\n')
		x87_emitted_instruction_checks(&lines)!
	} $else {
		eprintln('SKIP native x87 instruction oracle: requires x86-64')
	}
}

fn x87_emitted_instruction_checks(lines &[]string) ! {
	dir := os.join_path(os.vtmp_dir(), 'decomp_x87_instructions_c_${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	mut code := ir.prelude() + '\n#include <stdio.h>\nstatic uint64_t inputs[${ir.register_count}];\nstatic uint64_t data[8];\nuint64_t __entry_register(const char *name) {\n'
	for reg in 0 .. ir.register_count {
		code += 'if(strcmp(name,"${ir.register_name(reg)}")==0) return inputs[${reg}];\n'
	}
	code += 'return 0;\n}\n'
	for bits in [8, 16, 32, 64] {
		code += 'uint64_t __load${bits}(uint64_t p) { uint${bits}_t value;memcpy(&value,(const void *)(uintptr_t)p,sizeof value);return value;}\n'
		code += 'void __store${bits}(uint64_t p,uint64_t value) { uint${bits}_t part=(uint${bits}_t)value;memcpy((void *)(uintptr_t)p,&part,sizeof part);}\n'
	}
	mut seen := map[string]bool{}
	mut arguments := map[string]string{}
	mut checks := []string{}
	for line in *lines {
		parts := line.fields()
		encoded := parts[0].clone()
		// Arithmetic, scaling, a rounded memory store, and EFLAGS comparison.
		if encoded !in ['d8c1', 'd9fd', 'dd1f', 'dbf1'] { continue }
		mut values := []u64{}
		for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
		mut setup := 'memset(inputs,0,sizeof inputs);inputs[0]=UINT64_C(0x1122334455667788);inputs[7]=(uintptr_t)data;'
		for index, root in [x86.root_fpcw, x86.root_fpsw, x86.root_fptw] {
			setup += 'inputs[${root}]=UINT64_C(0x${values[1 + index]:x});'
		}
		for index in 0 .. 8 {
			setup += 'inputs[${x86.root_fpr0 + index}]=UINT64_C(0x${values[4 + 2 * index]:x});inputs[${x86.root_fpr0h + index}]=UINT64_C(0x${values[5 + 2 * index]:x});data[${index}]=UINT64_C(0x${values[20 + index]:x});'
		}
		mut check := setup
		for root in [x86.root_fpsw, x86.root_fpr0, x86.root_fpr0h,
			if encoded == 'dbf1' { x86.root_cf } else { x86.root_fptw }] {
			name := 'x87_case_${encoded}_${root}'
			if name !in seen {
				mut f := x87_fixture(encoded.clone(), root)!
				f.name = name.clone()
				ir.optimize(mut f)!
				code += ir.emit(&f)
				mut args := []string{}
				for reg in f.params { args << 'inputs[${reg}]' }
				arguments[name.clone()] = args.join(', ')
				seen[name.clone()] = true
			}
			expected := match root {
				x86.root_fpsw { values[29] }
				x86.root_fpr0 { values[31] }
				x86.root_fpr0h { values[32] }
				x86.root_cf { values[56] & 1 }
				else { values[30] }
			}
			mask := if root == x86.root_fpsw { values[0] } else { ~u64(0) }
			check += 'if((${name}(${arguments[name]})&UINT64_C(0x${mask:x}))!=UINT64_C(0x${expected & mask:x})) {fprintf(stderr,"${name}: emitted instruction mismatch\\n");return 1;}'
		}
		for lane in 0 .. 8 {
			check += 'if(data[${lane}]!=UINT64_C(0x${values[47 + lane]:x})) {fprintf(stderr,"${encoded}: emitted memory ${lane}\\n");return 1;}'
		}
		checks << '{${check}}'
	}
	assert seen.len == 16 && checks.len == 96
	code += '\nint main(void) {\n' + checks.join('\n') + '\nreturn 0;\n}\n'
	source := os.join_path(dir, 'check.c')
	binary_path := os.join_path(dir, 'check')
	os.write_file(source, code)!
	cc := os.getenv_opt('CC') or { 'cc' }
	compiled := os.exec([cc, '-std=c11', '-O2', '-ffp-contract=off', '-Werror', '-Wfatal-errors',
		source.clone(), '-lm', '-o', binary_path.clone()])
	assert compiled.exit_code == 0, compiled.output
	run := os.exec([binary_path])
	assert run.exit_code == 0, run.output
}
