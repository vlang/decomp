module ir

import os

fn test_printed_while_loop_and_typed_fields_execute_as_c() {
	mut loop := new_function('sum_down', 0x1000, .sysv)
	for i in 0 .. 4 { loop.add_block(0x1000 + u64(i * 16)) }
	zero := loop.append(0, Inst{ op: .constant, bits: 64 })
	loop.append(0, Inst{ op: .set_reg, reg: 0, bits: 64, a: zero })
	loop.set_term(0, Term{ kind: .jump, target: 1 })
	x := loop.append(1, Inst{ op: .get_reg, reg: 7, bits: 64 })
	condition := loop.append(1, Inst{ op: .ne, bits: 1, a: x, b: zero })
	loop.set_term(1, Term{ kind: .branch, cond: condition, target: 2, other: 3 })
	total := loop.append(2, Inst{ op: .get_reg, reg: 0, bits: 64 })
	sum := loop.append(2, Inst{ op: .add, bits: 64, a: total, b: x })
	loop.append(2, Inst{ op: .set_reg, reg: 0, bits: 64, a: sum })
	one := loop.append(2, Inst{ op: .constant, bits: 64, imm: 1 })
	next := loop.append(2, Inst{ op: .sub, bits: 64, a: x, b: one })
	loop.append(2, Inst{ op: .set_reg, reg: 7, bits: 64, a: next })
	loop.set_term(2, Term{ kind: .jump, target: 1 })
	result := loop.append(3, Inst{ op: .get_reg, reg: 0, bits: 64 })
	loop.set_term(3, Term{ kind: .ret, value: result })
	loop.params = [7]
	loop_text := emit(&loop)
	assert loop_text.contains('while (')
	mut field := new_function('field_roundtrip', 0x2000, .sysv)
	b := field.add_block(0x2000)
	p := field.append(b, Inst{ op: .entry_reg, reg: 7, bits: 64 })
	value := field.append(b, Inst{ op: .entry_reg, reg: 70, bits: 64 })
	offset := field.append(b, Inst{ op: .constant, bits: 64, imm: 8 })
	address := field.append(b, Inst{ op: .add, bits: 64, a: p, b: offset })
	field.append(b, Inst{ op: .store, bits: 64, a: address, b: value })
	loaded := field.append(b, Inst{ op: .load, bits: 64, a: address })
	field.set_term(b, Term{ kind: .ret, value: loaded })
	pointer := TypeHint{ kind: .pointer, bits: 64, name: 'Sample', structure: 0 }
	floating := TypeHint{ kind: .float_, bits: 64 }
	shown := Presentation{
		has_interface: true
		params:        [
			PresentedParameter{ reg: 7, name: 'sample', typ: pointer.clone() },
			PresentedParameter{ reg: 70, name: 'weight', typ: floating.clone() },
		]
		result:        floating.clone()
		value_types:   {
			p:      pointer.clone()
			loaded: floating.clone()
		}
		structures:    [PresentedStruct{ name: 'Sample', external: true, fields: [PresentedField{ offset: 8, bits: 64, name: 'nested.weight', path: true, typ: floating.clone() }] }]
	}
	field_text := emit_with(&field, &shown)
	assert field_text.contains('->nested.weight')
	assert field_text.contains('fd_bits64(') && field_text.contains('fd_float64(')
	// Signed presentation values still denote width-limited machine bitvectors.
	// A negative int32_t must zero-extend when a later IR instruction requests it.
	mut integer := new_function('signed_bits', 0x3000, .sysv)
	ib := integer.add_block(0x3000)
	input := integer.append(ib, Inst{ op: .entry_reg, reg: 7, bits: 64 })
	narrow := integer.append(ib, Inst{ op: .trunc, bits: 32, a: input })
	copy := integer.append(ib, Inst{ op: .zext, bits: 64, a: narrow })
	integer.set_term(ib, Term{ kind: .ret, value: copy })
	integer_presentation := Presentation{
		has_interface: true
		params:        [PresentedParameter{ reg: 7, name: 'number', typ: TypeHint{ bits: 64 } }]
		result:        TypeHint{ bits: 64 }
		value_types:   {
			narrow: TypeHint{ kind: .int_, bits: 32, signed: true }
		}
	}
	// Two uses keep the typed local materialized, exercising the conversion back.
	integer.append(ib, Inst{ op: .set_reg, bits: 32, reg: 0, a: narrow })
	integer_text := emit_with(&integer, &integer_presentation)
	mut tail := new_function('tail_pair', 0x4000, .sysv)
	tb := tail.add_block(0x4000)
	tail.calls << CallSite{ name: 'tail_target' }
	tail.set_term(tb, Term{ kind: .tail_call, site: 0, target_address: 0x5000 })
	tail_presentation := Presentation{
		has_interface: true
		result:        TypeHint{ bits: 64 }
		result_regs:   [
			0,
			70,
		]
		calls:         {
			-1: PresentedCall{ result: TypeHint{ bits: 64 } }
		}
	}
	tail_text := emit_with(&tail, &tail_presentation)
	mut concat := new_function('combine_lanes', 0x6000, .sysv)
	cb := concat.add_block(0x6000)
	high := concat.append(cb, Inst{ op: .entry_reg, reg: 7, bits: 32 })
	low := concat.append(cb, Inst{ op: .entry_reg, reg: 6, bits: 32 })
	combined := concat.append(cb, Inst{ op: .concat, bits: 64, a: high, b: low })
	concat.set_term(cb, Term{ kind: .ret, value: combined })
	concat.params = [7, 6]
	concat_text := emit(&concat)
	dir := os.join_path(@VMODROOT, 'build', 'emit-c-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'check.c')
	binary := os.join_path(dir, 'check')
	code := prelude() + '\nstruct Sample { uint64_t tag; struct { double weight; } nested; };\nuint64_t tail_target(void) { return 123; }\n' + loop_text + field_text + integer_text + tail_text + concat_text + r'
uint64_t __entry_register(const char *name) { (void)name; return 0; }
uint64_t __call_result(const char *name) { (void)name; return 456; }
int main(void) {
    for (uint64_t i = 0; i < 100; ++i) if (sum_down(i) != i * (i + 1) / 2) return 1;
    struct Sample sample = {0};
    const double values[] = {0.0, -0.0, 0.125, -17.5, 1.0e100};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        double result = field_roundtrip(&sample, values[i]);
        if (fd_bits64(result) != fd_bits64(values[i])) return 2;
        if (fd_bits64(sample.nested.weight) != fd_bits64(values[i])) return 3;
    }
    if (signed_bits(UINT64_C(0x12345678ffffffff)) != UINT64_C(0xffffffff)) return 4;
    if (signed_bits(UINT64_C(0x80000000)) != UINT64_C(0x80000000)) return 5;
    fd_result pair = tail_pair();
    if (pair.integer != 123 || pair.vector != 456) return 6;
    if (combine_lanes(UINT32_C(0x89abcdef), UINT32_C(0xfedcba98)) != UINT64_C(0x89abcdeffedcba98)) return 7;
    return 0;
}
'
	os.write_file(source, code)!
	cc := os.getenv_opt('CC') or { 'cc' }
	compiled := os.exec([cc, '-std=c11', '-O2', '-Werror', source.clone(), '-lm', '-o', binary.clone()])
	assert compiled.exit_code == 0, compiled.output
	run := os.exec([binary])
	assert run.exit_code == 0, run.output
}

struct ConcatCExample {
	high_bits int
	low_bits  int
	high      u64
	low       u64
	expected  u64
}

fn concat_c_function(name string, high_bits int, low_bits int) Function {
	mut f := new_function(name, 0x5000, .sysv)
	b := f.add_block(0x5000)
	high_input := f.append(b, Inst{ op: .entry_reg, reg: 7, bits: 64 })
	low_input := f.append(b, Inst{ op: .entry_reg, reg: 6, bits: 64 })
	high := f.append(b, Inst{ op: .trunc, bits: high_bits, a: high_input })
	low := f.append(b, Inst{ op: .trunc, bits: low_bits, a: low_input })
	joined := f.append(b, Inst{ op: .concat, bits: high_bits + low_bits, a: high, b: low })
	f.set_term(b, Term{ kind: .ret, value: joined })
	f.params = [7, 6]
	f.result_bits = high_bits + low_bits
	return f
}

fn test_emitted_concat_widens_narrow_high_half_before_shift() {
	// The expected bits are independent literals. No evaluator or generated C
	// expression computes the reference results. Extra input bits check that
	// widening the high operand still preserves both operand truncations.
	examples := [
		ConcatCExample{32, 32, 0x80000001, 0x89abcdef, 0x8000000189abcdef},
		ConcatCExample{32, 32, 0xffffffff, 0, 0xffffffff00000000},
		ConcatCExample{32, 32, 1, 0xffffffff, 0x00000001ffffffff},
		ConcatCExample{32, 32, 0xfedcba9880000001, 0x1234567889abcdef, 0x8000000189abcdef},
		ConcatCExample{16, 16, 0x8001, 0xabcd, 0x8001abcd},
		ConcatCExample{16, 16, 0xffff, 0xffff, 0xffffffff},
		ConcatCExample{16, 16, 0x123400018001, 0x8765abcd, 0x8001abcd},
		ConcatCExample{8, 8, 0xa5, 0x5a, 0xa55a},
		ConcatCExample{24, 8, 0xfedcba, 0x98, 0xfedcba98},
		ConcatCExample{8, 24, 0xab, 0xcdef12, 0xabcdef12},
		ConcatCExample{1, 63, 1, 0x0123456789abcdef, 0x8123456789abcdef},
		ConcatCExample{63, 1, 0x7fffffffffffffff, 1, 0xffffffffffffffff},
		ConcatCExample{1, 1, 1, 1, 3},
		ConcatCExample{3, 5, 0xfd, 0xf3, 0xb3},
	]
	mut functions := ''
	mut checks := ''
	memory := map[u64]u8{}
	for i, example in examples {
		raw := concat_c_function('concat_raw_${i}', example.high_bits, example.low_bits)
		verify(&raw)!
		mut optimized := raw.clone()
		optimized.name = 'concat_optimized_${i}'
		optimize(mut optimized)!
		mut registers := []u64{len: register_count}
		registers[7] = example.high
		registers[6] = example.low
		for f in [&raw, &optimized] {
			result := evaluate(f, &registers, &memory, 100)!
			assert result.return_value == example.expected, '${f.name}: IR result'
			ast := lower_ast(f)!
			statement_result := evaluate_ast(&ast, &registers, &memory, 100)!
			assert statement_result.return_value == example.expected, '${f.name}: AST result'
			functions += emit_ast(&ast, &Presentation{})
			checks += '    if (${f.name}(UINT64_C(0x${example.high:x}), UINT64_C(0x${example.low:x})) != UINT64_C(0x${example.expected:x})) return ${i + 1};\n'
		}
	}
	dir := os.join_path(os.vtmp_dir(), 'concat-c-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'check.c')
	code := prelude() + functions + '\nuint64_t __entry_register(const char *name) { (void)name; return 0; }\nint main(void) {\n' + checks + '    return 0;\n}\n'
	os.write_file(source, code)!
	cc := os.getenv_opt('CC') or { 'cc' }
	for optimization in ['-O0', '-O2'] {
		binary := os.join_path(dir, 'check${optimization}')
		// 32+32 rejects a shift of a uint32_t by 32 even before execution.
		// Shift instrumentation also rejects signed-int promotion overflow for
		// 16+16 and 8+24; trap mode needs no separate sanitizer runtime library.
		compiled := os.exec([cc.clone(), '-std=c11', optimization.clone(), '-Werror', '-fsanitize=shift',
			'-fsanitize-undefined-trap-on-error', source.clone(), '-lm', '-o', binary.clone()])
		assert compiled.exit_code == 0, compiled.output
		run := os.exec([binary])
		assert run.exit_code == 0, '${optimization}: emitted concat failed case ${run.exit_code}: ${run.output}'
	}
}
