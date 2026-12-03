// vtest vflags: -ownership
module lift

import arm64
import ir
import os
import strconv
import x86

fn atomic_function(word u32) !ir.Function {
	ins := arm64.decode_word(word, 0x1000)!
	mut f := ir.new_function('atomic_${word:x}', 0x1000, .aapcs64)
	block := f.add_block(0x1000)
	if !lift_arm64_instruction(mut f, block, &ins) { return error('unlifted ${ins.text}') }
	root := x86.arm_x0 + if ins.mnemonic.starts_with('cas') { 1 } else { 2 }
	result := read_root(mut f, block, root, 64, 0x1000)
	f.set_term(block, ir.Term{ kind: .ret, value: result })
	ir.verify(&f)!
	return f
}

fn test_atomic_effects_are_ordered_and_unmapped_or_unaligned_memory_is_not_fabricated() {
	mut f := atomic_function(0xb8e10062)! // ldaddal w1,w2,[x3]
	assert f.effects.len == 0 && f.intrinsics.len == 1 && !f.intrinsics[0].pure
	assert f.intrinsics[0].name == 'arm64_atomic_rmw'
	assert f.insts[f.intrinsics[0].args[3]].imm == 3
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_x0 + 1] = 5
	regs[x86.arm_x0 + 3] = 0x4000
	mut memory := map[u64]u8{}
	for i in 0 .. 4 { memory[u64(0x4000 + i)] = 0xff }
	before := ir.evaluate(&f, &regs, &memory, 1000)!
	assert before.return_value == 0xffffffff && before.stores.len == 1
	assert before.memory[0x4000] == 4 && before.memory[0x4001] == 0
	ir.optimize(mut f)!
	assert f.insts.filter(it.op == .intrinsic).len == 1
	after := ir.evaluate(&f, &regs, &memory, 1000)!
	assert before.return_value == after.return_value && before.memory == after.memory && before.stores == after.stores
	regs[x86.arm_x0 + 3] = 0x4001
	if _ := ir.evaluate(&f, &regs, &memory, 1000) {
		assert false
	} else {
		assert err.msg().contains('unaligned')
	}
	regs[x86.arm_x0 + 3] = 0x5000
	if _ := ir.evaluate(&f, &regs, &memory, 1000) {
		assert false
	} else {
		assert err.msg().contains('unmapped')
	}
	// Rt=ZR is the store alias: the discarded load does not acquire.
	store := atomic_function(0xb8e1007f)!
	assert store.insts[store.intrinsics[0].args[3]].imm == 2
	// CAS uses the encoded Rt rule, even though Rs holds its returned old value.
	cas_zero_replacement := atomic_function(0x88e1fc7f)! // casal w1,wzr,[x3]
	assert cas_zero_replacement.insts[cas_zero_replacement.intrinsics[0].args[3]].imm == 2
	cas_discarded_result := atomic_function(0x88fffc62)! // casal wzr,w2,[x3]
	assert cas_discarded_result.insts[cas_discarded_result.intrinsics[0].args[3]].imm == 3
	// Decoding a reservation operation is not a fabricated successful STXR.
	for word in [u32(0x885f7c41), 0x88037c41, 0xd5033f5f] {
		ins := arm64.decode_word(word, 0x1000)!
		mut unsupported := ir.new_function('exclusive', 0x1000, .aapcs64)
		block := unsupported.add_block(0x1000)
		assert !lift_arm64_instruction(mut unsupported, block, &ins)
	}
}

fn atomic_native_lines() ![]string {
	mut compiler := 'cc'
	mut runner := []string{}
	$if !arm64 {
		compiler = os.find_abs_path_of_executable('aarch64-linux-gnu-gcc') or { return error('SKIP AArch64 LSE native oracle: cross compiler unavailable') }
		qemu := os.find_abs_path_of_executable('qemu-aarch64') or { return error('SKIP AArch64 LSE native oracle: qemu-aarch64 unavailable') }
		runner = [qemu, '-cpu', 'max']
	}
	path := os.join_path(os.vtmp_dir(), 'decomp_arm64_atomics_${os.getpid()}')
	defer { os.rm(path) or {} }
	source := os.join_path(@VMODROOT, 'lift', 'testdata', 'arm64_atomics_native.c')
	compiled := os.exec([compiler, '-O2', '-march=armv8.1-a+lse', '-static', source, '-o',
		path.clone()])
	assert compiled.exit_code == 0, compiled.output
	runner << path
	run := os.exec(runner)
	assert run.exit_code == 0, run.output
	if run.output.starts_with('SKIP ') { return error(run.output.trim_space()) }
	return run.output.split_into_lines().filter(it.len > 0)
}

fn test_scalar_lse_against_independent_native_instructions() {
	lines := atomic_native_lines() or {
		eprintln(err)
		return
	}
	assert lines.len == 160 * 64
	mut forms := map[u32][]string{}
	for line in lines {
		word := u32(strconv.parse_uint(line.all_before(' '), 16, 32)!)
		forms[word] << line
	}
	assert forms.len == 160
	for word, cases in forms {
		before := atomic_function(word)!
		mut after := before.clone()
		ir.optimize(mut after)!
		ir.verify(&after)!
		ast := ir.lower_ast(&after)!
		ir.check_ast(&ast)!
		cas := word & 0x3fa07c00 == 0x08a07c00
		for line in cases {
			parts := line.fields()
			mut values := []u64{}
			for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
			mut regs := []u64{len: ir.register_count, init: 0xa5a5a5a5a5a5a5a5}
			regs[x86.arm_x0 + 1] = if cas { values[3] } else { values[2] }
			regs[x86.arm_x0 + 2] = if cas { values[2] } else { u64(0xfeedfacebeefcafe) }
			regs[x86.arm_x0 + 3] = 0x4000
			mut memory := map[u64]u8{}
			for byte in 0 .. 8 { memory[u64(0x4000 + byte)] = u8(values[1] >> (8 * byte)) }
			for function in [&before, &after] {
				result := ir.evaluate(function, &regs, &memory, 10000)!
				assert result.return_value == values[4], '${line}: return ${result.return_value:x}'
				for byte in 0 .. 8 {
					assert result.memory[u64(0x4000 + byte)] == u8(values[5] >> (8 * byte)), '${line}: byte ${byte}'
				}
				assert result.stores.len == if cas && (values[1] & ir.width_mask(int(values[0]))) != (values[3] & ir.width_mask(int(values[0]))) {
					0
				} else {
					1
				}
			}
			statement := ir.evaluate_ast(&ast, &regs, &memory, 10000)!
			assert statement.return_value == values[4], '${line}: AST return'
			for byte in 0 .. 8 {
				assert statement.memory[u64(0x4000 + byte)] == u8(values[5] >> (8 * byte)), '${line}: AST byte ${byte}'
			}
		}
	}
	atomic_emitted_c(&forms)!
}

fn atomic_emitted_c(forms &map[u32][]string) ! {
	dir := os.join_path(os.vtmp_dir(), 'decomp_atomic_c_${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	// Quality/source-oracle consumers read the public header directly, so this
	// path also verifies that emitted atomics need no hidden extra include.
	mut code := os.read_file(os.join_path(@VMODROOT, 'ir', 'prelude.h'))! + '\n#include <stdio.h>\nstatic uint64_t inputs[${ir.register_count}];\nstatic _Alignas(8) uint64_t data;\nuint64_t __entry_register(const char *name) {\n'
	for root in 0 .. ir.register_count {
		code += 'if(strcmp(name,"${ir.register_name(root)}")==0)return inputs[${root}];\n'
	}
	code += 'return 0; }\n'
	mut checks := []string{}
	for word, cases in *forms {
		mut f := atomic_function(word)!
		ir.optimize(mut f)!
		code += ir.emit(&f)
		mut args := []string{}
		for root in f.params { args << 'inputs[${root}]' }
		cas := word & 0x3fa07c00 == 0x08a07c00
		// Every form, with zero, all-ones, signed boundaries, and both CAS outcomes.
		for index in [0, 1, 16, 17, 24, 25, 32, 33, 48, 49, 63] {
			parts := cases[index].fields()
			mut values := []u64{}
			for part in parts[1..] { values << strconv.parse_uint(part, 16, 64)! }
			x1 := if cas { values[3] } else { values[2] }
			x2 := if cas { values[2] } else { u64(0xfeedfacebeefcafe) }
			checks << '{ data=UINT64_C(0x${values[1]:x}); inputs[${x86.arm_x0 + 1}]=UINT64_C(0x${x1:x}); inputs[${x86.arm_x0 + 2}]=UINT64_C(0x${x2:x}); inputs[${x86.arm_x0 + 3}]=(uintptr_t)&data; uint64_t got=atomic_${word:x}(${args.join(', ')}); if(got!=UINT64_C(0x${values[4]:x}) || data!=UINT64_C(0x${values[5]:x})) { fprintf(stderr,"${word:x} case ${index}: got=%llx memory=%llx\\n",(unsigned long long)got,(unsigned long long)data); return 1; } }'
		}
	}
	code += '\nint main(void) {\n' + checks.join('\n') + '\nreturn 0; }\n'
	source := os.join_path(dir, 'atomic.c')
	binary_path := os.join_path(dir, 'atomic')
	os.write_file(source, code)!
	for level in ['-O0', '-O2'] {
		compiled := os.exec(['cc', '-std=c11', level, '-Werror', '-Wfatal-errors', source.clone(),
			'-lm', '-o', binary_path.clone()])
		assert compiled.exit_code == 0, compiled.output
		run := os.exec([binary_path.clone()])
		assert run.exit_code == 0, run.output
	}
}
