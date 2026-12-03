// vtest vflags: -ownership
module lift

import encoding.hex
import ir
import os
import strconv
import x86

fn modern_vector_function(encoded string, result_root int) !ir.Function {
	code := hex.decode(encoded)!
	ins := x86.decode(&code, 0x1000)!
	mut f := ir.new_function('modern_vector', 0x1000, .sysv)
	mut block := f.add_block(0x1000)
	if next := lift_evex(mut f, block, &ins) {
		block = next
	} else if !lift_instruction(mut f, block, &ins) {
		return error('unsupported instruction ${ins.text}')
	}
	result := read_root(mut f, block, result_root, ir.register_bits(result_root), 0x1000)
	f.result_bits = ir.register_bits(result_root)
	f.set_term(block, ir.Term{ kind: .ret, value: result })
	ir.verify(&f)!
	return f
}

fn modern_vector_run(encoded string, registers &[]u64, memory &map[u64]u8, result_root int) !ir.EvalResult {
	before := modern_vector_function(encoded, result_root)!
	a := ir.evaluate(&before, registers, memory, 100000)!
	mut after := before.clone()
	ir.optimize(mut after)!
	ir.verify(&after)!
	b := ir.evaluate(&after, registers, memory, 100000)!
	assert a.return_value == b.return_value
	assert a.memory == b.memory && a.stores == b.stores
	assert a.undefined_registers == b.undefined_registers
	for index in 0 .. ir.register_count {
		if !a.undefined_registers[index] {
			assert a.registers[index] == b.registers[index], '${encoded}: register ${index}'
		}
	}
	ast := ir.lower_ast(&after)!
	ir.check_ast(&ast)!
	c := ir.evaluate_ast(&ast, registers, memory, 100000)!
	assert b.return_value == c.return_value && b.memory == c.memory
	return b
}

fn test_masked_evex_memory_does_not_access_disabled_lanes() {
	mut regs := []u64{len: ir.register_count}
	regs[0] = 0x4000
	regs[x86.root_k0 + 1] = 1
	for lane in 0 .. 8 { regs[lane_root(0, lane)] = u64(0x1234567887654321) + u64(lane) }
	// vmovdqu32 zmm0{k1}{z},[rax]: only the first dword is mapped.
	mut memory := map[u64]u8{}
	for i, byte in [u8(0x78), 0x56, 0x34, 0x12] { memory[u64(0x4000 + i)] = byte }
	result := modern_vector_run('62f17ec96f00', &regs, &memory, lane_root(0, 0))!
	assert result.registers[lane_root(0, 0)] == 0x12345678
	for lane in 1 .. 8 {
		assert result.registers[lane_root(0, lane)] == 0
	}
	// All-zero masks must also tolerate a completely unavailable memory map.
	regs[x86.root_k0 + 1] = 0
	empty := map[u64]u8{}
	zero := modern_vector_run('62f17ec96f00', &regs, &empty, lane_root(0, 0))!
	assert zero.return_value == 0
	// Enabling the unmapped second dword must restore the memory failure.
	regs[x86.root_k0 + 1] = 2
	f := modern_vector_function('62f17ec96f00', lane_root(0, 0))!
	if _ := ir.evaluate(&f, &regs, &memory, 100000) {
		assert false, 'enabled unmapped lane did not fault'
	}
}

fn test_evex_merge_zero_upper_and_high_register_aliases() {
	mut regs := []u64{len: ir.register_count}
	regs[x86.root_k0 + 1] = 1
	regs[lane_root(0, 0)] = 0xaaaaaaaa55555555
	regs[lane_root(1, 0)] = 0x0000000300000002
	regs[lane_root(2, 0)] = 0x0000000700000005
	for lane in 2 .. 8 { regs[lane_root(0, lane)] = ~u64(0) }
	memory := map[u64]u8{}
	// vpaddd xmm0{k1},xmm1,xmm2; merging preserves the inactive dwords.
	result := modern_vector_run('62f17509fec2', &regs, &memory, lane_root(0, 0))!
	assert result.return_value == 0xaaaaaaaa00000007
	for lane in 2 .. 8 {
		assert result.registers[lane_root(0, lane)] == 0
	}
	mut set := x86.RegSet{}
	set.add_register(.zmm31)
	set.add_register(.k7)
	for lane in 0 .. 8 {
		assert set.contains(lane_root(31, lane))
	}
	assert set.contains(x86.root_k0 + 7)
	assert !set.contains(x86.root_k0 + 6)
	other := x86.RegSet{}
	assert set.union(other).roots() == set.roots()
	assert set.difference(set).is_empty()
	// vpxord zmm31{k7},zmm17,zmm30 exercises the entire high-register bank.
	regs[x86.root_k0 + 7] = 0x5555
	for lane in 0 .. 8 {
		regs[lane_root(31, lane)] = 0xaabbccdd12345678
		regs[lane_root(17, lane)] = u64(lane) << 32 | u64(lane + 1)
		regs[lane_root(30, lane)] = ~u64(0)
	}
	high := modern_vector_run('62017547effe', &regs, &memory, lane_root(31, 0))!
	for lane in 0 .. 8 {
		assert high.registers[lane_root(31, lane)] == u64(0xaabbccdd00000000) | u64(~u32(lane + 1))
	}
}

fn test_gather_masks_signed_indices_and_scatter_effects() {
	mut regs := []u64{len: ir.register_count}
	regs[7] = 0x4010
	regs[x86.root_k0 + 1] = 3
	regs[lane_root(2, 0)] = 0x00000002ffffffff // signed dword indices -1,2
	regs[lane_root(0, 0)] = 0xaaaaaaaaaaaaaaaa
	mut memory := map[u64]u8{}
	for index, value in [u32(0x12345678), 0x89abcdef] {
		at := if index == 0 { u64(0x400c) } else { u64(0x4018) }
		for byte in 0 .. 4 { memory[at + u64(byte)] = u8(value >> (8 * byte)) }
	}
	// vpgatherdd zmm0{k1},[rdi+zmm2*4]
	result := modern_vector_run('62f27d49900497', &regs, &memory, lane_root(0, 0))!
	assert result.return_value == 0x89abcdef12345678
	assert result.registers[x86.root_k0 + 1] == 0
	regs[lane_root(0, 0)] = 0x1122334455667788
	// vpscatterdd [rdi+zmm2*4]{k1},zmm0
	scattered := modern_vector_run('62f27d49a00497', &regs, &memory, x86.root_k0 + 1)!
	assert scattered.return_value == 0
	assert scattered.stores.len == 2
	assert scattered.memory[0x400c] == 0x88 && scattered.memory[0x4018] == 0x44
}

fn test_mmx_tag_state_and_emms() {
	mut regs := []u64{len: ir.register_count}
	regs[x86.root_fpr0] = 0x7f80ff0102030405
	regs[x86.root_fpr0 + 1] = 0x0101010101010101
	regs[x86.root_fpsw] = 0x3800
	regs[x86.root_fptw] = 0xffff
	memory := map[u64]u8{}
	result := modern_vector_run('0ffcc1', &regs, &memory, x86.root_fpr0)!
	assert result.return_value == 0x8081000203040506
	assert result.registers[x86.root_fpsw] & 0x3800 == 0
	assert result.registers[x86.root_fptw] == 0
	assert result.registers[x86.root_fpr0h] == 0xffff
	empty := modern_vector_run('0f77', &result.registers, &memory, x86.root_fptw)!
	assert empty.return_value == 0xffff
	regs[x86.root_fpsw] = 0x7941
	reset := modern_vector_run('0f77', &regs, &memory, x86.root_fpsw)!
	assert reset.return_value == 0x4141
}

fn test_mmx_and_opmask_against_independent_native_cpu() {
	$if amd64 && !windows {
		for suite in ['mmx', 'opmask'] {
			source := os.join_path(@VMODROOT, 'lift', 'testdata', '${suite}_native.c')
			path := os.join_path(os.vtmp_dir(), 'decomp_${suite}_${os.getpid()}')
			defer { os.rm(path) or {} }
			compiled := os.exec(['cc', '-O2', '-mno-red-zone', source, '-o', path.clone()])
			assert compiled.exit_code == 0, compiled.output
			run := os.exec([path.clone()])
			assert run.exit_code == 0, run.output
			if run.output.starts_with('SKIP ') {
				eprintln(run.output.trim_space())
				continue
			}
			lines := run.output.split_into_lines().filter(it.len > 0)
			mut encodings := []string{}
			for line in lines {
				code := line.all_before(' ')
				if code !in encodings { encodings << code }
			}
			for encoded in encodings {
				root := if suite == 'mmx' { x86.root_fpr0 } else { x86.root_k0 }
				before := modern_vector_function(encoded.clone(), root)!
				mut after := before.clone()
				ir.optimize(mut after)!
				ir.verify(&after)!
				for line in lines {
					if !line.starts_with(encoded + ' ') { continue }
					parts := line.fields()
					mut values := []u64{}
					for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
					mut regs := []u64{len: ir.register_count}
					if suite == 'mmx' {
						regs[x86.root_fpr0] = values[0]
						regs[x86.root_fpr0 + 1] = values[1]
					} else {
						regs[x86.root_k0] = 0x0123456789abcdef
						regs[x86.root_k0 + 1] = values[0]
						regs[x86.root_k0 + 2] = values[1]
					}
					memory := map[u64]u8{}
					for function in [&before, &after] {
						result := ir.evaluate(function, &regs, &memory, 100000)!
						assert result.return_value == values[2], '${suite} ${line}: got ${result.return_value:x}'
						if suite == 'opmask' {
							for index, bit in [0, 2, 4, 6, 7, 11] {
								assert result.registers[16 + index] == (values[3] >> bit) & 1, '${line}: flag${bit}'
							}
						}
					}
				}
			}
			assert lines.len >= 1000
		}
	} $else {
		eprintln('SKIP MMX/opmask native oracle: requires x86-64')
	}
}

fn test_evex_register_memory_and_broadcast_forms_against_native_cpu() {
	$if amd64 && !windows {
		source := os.join_path(@VMODROOT, 'lift', 'testdata', 'evex_native.c')
		path := os.join_path(os.vtmp_dir(), 'decomp_evex_${os.getpid()}')
		defer { os.rm(path) or {} }
		compiled := os.exec(['cc', '-O2', '-mno-red-zone', source, '-o', path.clone()])
		assert compiled.exit_code == 0, compiled.output
		run := os.exec([path.clone()])
		assert run.exit_code == 0, run.output
		if run.output.starts_with('SKIP ') {
			eprintln(run.output.trim_space())
			return
		}
		lines := run.output.split_into_lines().filter(it.len > 0)
		mut encodings := []string{}
		for line in lines {
			encoded := line.all_before(' ')
			if encoded !in encodings { encodings << encoded }
		}
		for encoded in encodings {
			before := modern_vector_function(encoded.clone(), lane_root(0, 0))!
			mut after := before.clone()
			ir.optimize(mut after)!
			ir.verify(&after)!
			ast := ir.lower_ast(&after)!
			ir.check_ast(&ast)!
			for line in lines {
				if !line.starts_with(encoded + ' ') { continue }
				parts := line.fields()
				assert parts.len == 52, line
				mut values := []u64{}
				for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
				mut regs := []u64{len: ir.register_count}
				regs[7] = 0x4000
				regs[x86.root_k0 + 1] = values[0]
				for reg in 0 .. 3 {
					for lane in 0 .. 8 { regs[lane_root(reg, lane)] = values[1 + 8 * reg + lane] }
				}
				mut memory := map[u64]u8{}
				for lane in 0 .. 8 {
					for byte in 0 .. 8 {
						memory[u64(0x4000 + lane * 8 + byte)] = u8(values[25 + lane] >> (8 * byte))
					}
				}
				for function in [&before, &after] {
					result := ir.evaluate(function, &regs, &memory, 100000)!
					for lane in 0 .. 8 {
						assert result.registers[lane_root(0, lane)] == values[33 + lane], '${line}: lane ${lane} got ${result.registers[lane_root(0, lane)]:x}'
						for byte in 0 .. 8 {
							assert result.memory[u64(0x4000 + lane * 8 + byte)] == u8(values[41 + lane] >> (8 * byte)), '${encoded}: memory byte ${lane * 8 + byte}'
						}
					}
					assert result.registers[x86.root_k0] == values[49], '${line}: k0'
					assert result.registers[x86.root_k0 + 1] == values[50], '${line}: k1'
				}
				statement := ir.evaluate_ast(&ast, &regs, &memory, 100000)!
				assert statement.return_value == values[33], '${encoded}: AST result'
				for lane in 0 .. 8 {
					for byte in 0 .. 8 {
						assert statement.memory[u64(0x4000 + lane * 8 + byte)] == u8(values[41 + lane] >> (8 * byte)), '${encoded}: AST memory'
					}
				}
			}
		}
		assert lines.len == 271 * 12
		modern_vector_emitted_c(&lines, 8)!
	} $else {
		eprintln('SKIP AVX-512 vector native oracle: requires x86-64')
	}
}

// Compile a representative set of independently observed CPU results through
// the complete IR -> optimized SSA -> statement AST -> C path. Masked memory,
// arithmetic, comparison results, and a source/destination alias are included.
fn modern_vector_emitted_c(lines &[]string, minimum_forms int) ! {
	dir := os.join_path(os.vtmp_dir(), 'decomp_modern_c_${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	mut code := ir.prelude() + '\n#include <stdio.h>\nstatic uint64_t inputs[${ir.register_count}];\nstatic _Alignas(64) uint64_t data[8];\nuint64_t __entry_register(const char *name) {\n'
	for reg in 0 .. ir.register_count {
		code += ' if (strcmp(name, "${ir.register_name(reg)}") == 0) return inputs[${reg}];\n'
	}
	code += ' return 0;\n}\n'
	for bits in [8, 16, 32, 64] {
		code += 'uint64_t __load${bits}(uint64_t p) { uint${bits}_t value; memcpy(&value,(const void *)(uintptr_t)p,sizeof value); return value; }\n'
		code += 'void __store${bits}(uint64_t p,uint64_t value) { uint${bits}_t part=(uint${bits}_t)value; memcpy((void *)(uintptr_t)p,&part,sizeof part); }\n'
	}
	mut seen := map[string]bool{}
	mut selected := map[string]bool{}
	mut arguments := map[string]string{}
	mut checks := []string{}
	for line in *lines {
		parts := line.fields()
		encoded := parts[0].clone()
		bytes := hex.decode(encoded.clone())!
		ins := x86.decode(&bytes, 0x1000)!
		if ins.mnemonic !in ['vpaddsb', 'vminps', 'vpcmpeqd', 'vmovdqu32', 'vpsllw', 'vpgatherdd',
			'vpscatterdd'] {
			continue
		}
		// Keep one encoding per operation plus distinct load/store and alias forms.
		key := '${ins.mnemonic}_${ins.reads_memory}_${ins.writes_memory}_${ins.operands.last().reg}'
		if encoded !in seen && key in selected { continue }
		comparison := ins.mnemonic == 'vpcmpeqd'
		name := 'emitted_${encoded}'
		if encoded !in seen {
			mut f := modern_vector_function(encoded.clone(), if comparison {
				x86.root_k0
			} else {
				lane_root(0, 0)
			})!
			f.name = name.clone()
			ir.optimize(mut f)!
			code += ir.emit(&f)
			mut args := []string{}
			for reg in f.params { args << 'inputs[${reg}]' }
			arguments[encoded.clone()] = args.join(', ')
			seen[encoded.clone()] = true
			selected[key] = true
		}
		mut values := []u64{}
		for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
		base_offset := if ins.mnemonic.contains('gather') || ins.mnemonic.contains('scatter') {
			32
		} else {
			0
		}
		mut setup := 'memset(inputs, 0, sizeof inputs); inputs[7]=(uintptr_t)data+${base_offset}; inputs[${x86.root_k0 + 1}]=UINT64_C(0x${values[0]:x});'
		for reg in 0 .. 3 {
			for lane in 0 .. 8 {
				setup += ' inputs[${lane_root(reg, lane)}]=UINT64_C(0x${values[1 + 8 * reg + lane]:x});'
			}
		}
		for lane in 0 .. 8 { setup += ' data[${lane}]=UINT64_C(0x${values[25 + lane]:x});' }
		expected := values[if comparison { 49 } else { 33 }]
		mut check := '${setup} uint64_t got=${name}(${arguments[encoded]}); if(got!=UINT64_C(0x${expected:x})) { fprintf(stderr,"${encoded}: emitted C result %llx\\n",(unsigned long long)got); return 1; }'
		for lane in 0 .. 8 {
			check += ' if(data[${lane}]!=UINT64_C(0x${values[41 + lane]:x})) { fprintf(stderr,"${encoded}: emitted C memory ${lane}\\n"); return 1; }'
		}
		checks << ' { ${check} }'
	}
	assert seen.len >= minimum_forms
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

fn test_gather_scatter_against_independent_native_cpu() {
	$if amd64 && !windows {
		source := os.join_path(@VMODROOT, 'lift', 'testdata', 'gather_native.c')
		path := os.join_path(os.vtmp_dir(), 'decomp_vsib_${os.getpid()}')
		defer { os.rm(path) or {} }
		compiled := os.exec(['cc', '-O2', '-mno-red-zone', source, '-o', path.clone()])
		assert compiled.exit_code == 0, compiled.output
		run := os.exec([path.clone()])
		assert run.exit_code == 0, run.output
		if run.output.starts_with('SKIP ') {
			eprintln(run.output.trim_space())
			return
		}
		lines := run.output.split_into_lines().filter(it.len > 0)
		mut encodings := []string{}
		mut emitted_lines := []string{}
		for line in lines {
			encoded := line.all_before(' ')
			if encoded !in encodings { encodings << encoded }
		}
		for encoded in encodings {
			before := modern_vector_function(encoded.clone(), lane_root(0, 0))!
			mut after := before.clone()
			ir.optimize(mut after)!
			ir.verify(&after)!
			ast := ir.lower_ast(&after)!
			ir.check_ast(&ast)!
			for line in lines {
				if !line.starts_with(encoded + ' ') { continue }
				parts := line.fields()
				assert parts.len == 59
				mut values := []u64{}
				for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
				mut regs := []u64{len: ir.register_count}
				regs[7] = 0x4020
				regs[x86.root_k0 + 1] = values[0]
				for reg in 0 .. 3 {
					for lane in 0 .. 8 { regs[lane_root(reg, lane)] = values[1 + 8 * reg + lane] }
				}
				mut memory := map[u64]u8{}
				for lane in 0 .. 8 {
					for byte in 0 .. 8 {
						memory[u64(0x4000 + lane * 8 + byte)] = u8(values[25 + lane] >> (8 * byte))
					}
				}
				for function in [&before, &after] {
					result := ir.evaluate(function, &regs, &memory, 100000)!
					for lane in 0 .. 8 {
						assert result.registers[lane_root(0, lane)] == values[33 + lane], '${encoded}: data lane ${lane}'
						assert result.registers[lane_root(1, lane)] == values[49 + lane], '${encoded}: mask lane ${lane}'
						for byte in 0 .. 8 {
							assert result.memory[u64(0x4000 + lane * 8 + byte)] == u8(values[41 + lane] >> (8 * byte)), '${encoded}: stored byte ${lane * 8 + byte}'
						}
					}
					assert result.registers[x86.root_k0 + 1] == values[57], '${encoded}: opmask result'
				}
				statement := ir.evaluate_ast(&ast, &regs, &memory, 100000)!
				assert statement.return_value == values[33], '${encoded}: AST value'
				for lane in 0 .. 8 {
					for byte in 0 .. 8 {
						assert statement.memory[u64(0x4000 + lane * 8 + byte)] == u8(values[41 + lane] >> (8 * byte)), '${encoded}: AST stored byte'
					}
				}
				emitted_lines << '${encoded} ${parts[1..50].join(' ')} 0000000000000000 ${parts[58]}'
			}
		}
		assert lines.len == 64 * 12
		modern_vector_emitted_c(&emitted_lines, 2)!
	} $else {
		eprintln('SKIP VSIB native oracle: requires x86-64 AVX-512')
	}
}
