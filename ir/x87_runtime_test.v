// vtest vflags: -ownership
// SPDX-License-Identifier: MIT
module ir

import os

fn test_x87_portable_runtime_and_independent_native_oracle() {
	source := os.join_path(@VMODROOT, 'ir', 'testdata', 'x87_runtime_native.c')
	path := os.join_path(os.vtmp_dir(), 'decomp_x87_runtime_${os.getpid()}')
	defer { os.rm(path) or {} }
	cc := os.getenv_opt('CC') or { 'cc' }
	compiled := os.exec([cc, '-std=c11', '-O2', source, '-o', path.clone()])
	assert compiled.exit_code == 0, compiled.output
	run := os.exec([path])
	assert run.exit_code == 0, run.output
	assert run.output.contains('x87 runtime comparisons passed')
}

fn x87_projection_function(component int) Function {
	mut f := new_function('x87_part${component}', 0x1000, .sysv)
	b := f.add_block(0x1000)
	a := f.append(b, Inst{ op: .entry_reg, bits: 64, reg: 7 })
	c := f.append(b, Inst{ op: .entry_reg, bits: 64, reg: 6 })
	cw := f.append(b, Inst{ op: .entry_reg, bits: 64, reg: 2 })
	a_exp := f.append(b, Inst{ op: .constant, bits: 16, imm: 0x3fff })
	c_exp := f.append(b, Inst{ op: .constant, bits: 16, imm: 0x3fc3 })
	site := f.add_intrinsic(IntrinsicSite{
		name:        'x87_add'
		args:        [a, a_exp, c, c_exp, cw]
		result_bits: [64, 16, 16]
		pure:        true
	})
	token := f.append(b, Inst{ op: .intrinsic, bits: 64, imm: u64(site) })
	width := if component == 0 { 64 } else { 16 }
	value := f.append(b, Inst{ op: .intrinsic_result, bits: width, a: token, imm: u64(component) })
	f.set_term(b, Term{ kind: .ret, value: value })
	f.params = [7, 6, 2]
	f.result_bits = width
	// This synthetic pure-value fixture is already SSA. Register-form lifting
	// would additionally introduce an ABI stack snapshot, unrelated to these
	// projections and requiring a caller-supplied machine-state binding in C.
	f.form = .ssa
	return f
}

fn test_x87_tuple_projections_execute_as_standalone_c() {
	mut functions := ''
	mut checks := ''
	memory := map[u64]u8{}
	for component in 0 .. 3 {
		mut f := x87_projection_function(component)
		verify(&f)!
		for cw, expected in {
			u64(0x37f): [u64(0x8000000000000008), 0x3fff, 0]
			u64(0x27f): [u64(0x8000000000000000), 0x3fff, 0x20]
			u64(0xa7f): [u64(0x8000000000000800), 0x3fff, 0x220]
		} {
			mut regs := []u64{len: register_count}
			regs[7] = 0x8000000000000000
			regs[6] = 0x8000000000000000
			regs[2] = cw
			assert evaluate(&f, &regs, &memory, 1000)!.return_value == expected[component]
			checks += 'if (${f.name}(UINT64_C(0x8000000000000000), UINT64_C(0x8000000000000000), ${cw}) != UINT64_C(0x${expected[component]:x})) return ${component + 1};\n'
		}
		optimize(mut f)!
		ast := lower_ast(&f)!
		text := emit_ast(&ast, &Presentation{})
		assert text.contains('fd_x87_value("x87_add"')
		functions += text
	}
	dir := os.join_path(os.vtmp_dir(), 'decomp_x87_emit_${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'check.c')
	binary := os.join_path(dir, 'check')
	os.write_file(source, prelude() + functions + '\nint main(void) {\n' + checks + 'return 0;\n}\n')!
	cc := os.getenv_opt('CC') or { 'cc' }
	compiled := os.exec([cc, '-std=c11', '-O2', '-Werror', source.clone(), '-lm', '-o', binary.clone()])
	assert compiled.exit_code == 0, compiled.output
	run := os.exec([binary])
	assert run.exit_code == 0, run.output
}

fn test_x87_malformed_or_reserved_modes_do_not_use_an_oracle() {
	name := 'x87_add'
	for args in [
		[]u64{},
		[u64(0x8000000000000000), 0x3fff, 0x8000000000000000, 0x3fff, 0x17f],
	] {
		assert eval_intrinsic(&name, &args) == none
		mut trace := EvalTrace{}
		site := IntrinsicSite{ name: name, result_bits: [64, 16, 16], pure: true }
		if _ := intrinsic_values(&site, &args, 0x1000, EvalOptions{ model_effects: true }, mut trace) {
			assert false, 'unsupported x87 mode was replaced with an oracle'
		} else {
			assert err.msg().contains('unsupported x87 control mode')
		}
	}
}
