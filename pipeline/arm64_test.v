// vtest vflags: -ownership
// Cross-host checks against an independently generated LLVM AArch64 executable.
module pipeline

import analysis
import ir
import math.bits as fbits
import os
import project

fn arm64_placed(header string, prototype string, abi ir.Abi) PlacedSig {
	types := project.parse_types_for_target(&header, project_target_abi(abi)) or { panic(err) }
	sig := project.validate_signature(&prototype, &types) or { panic(err) }
	return place_signature(&sig.types, &sig, abi)
}

fn test_arm64_scalar_and_hidden_result_signature_placement() {
	for abi in [ir.Abi.aapcs64, .darwin_arm64, .windows_arm64] {
		scalars := arm64_placed('', 'double f(int a, float b, int c, double d)', abi)
		assert scalars.params.map(it.loc.reg) == [134, 170, 135, 172]
		assert scalars.result?.reg == 170
		nine := arm64_placed('', 'int f(int a, int b, int c, int d, int e, int f, int g, int h, int i)', abi)
		assert nine.params[..8].map(it.loc.reg) == [134, 135, 136, 137, 138, 139, 140, 141]
		assert nine.params[8].loc == analysis.Location{ kind: .stack, offset: 0 }
		large := arm64_placed('struct R { uint64_t a; uint64_t b; uint64_t c; };', 'struct R f(int n, struct R value)', abi)
		assert large.hidden_result && large.result?.reg == 142
		assert large.params.map(it.loc.reg) == [134, 135]
		assert large.params[1].indirect
	}
}

fn test_arm64_hfa_and_small_integer_aggregates() {
	hfa := arm64_placed('struct F { float a; float b; float c; float d; };', 'struct F f(struct F value, int n)', .aapcs64)
	assert hfa.result?.reg == 170
	assert hfa.result_regs == [170, 172, 174, 176]
	assert hfa.params.map(it.loc.reg) == [170, 172, 174, 176, 134]
	assert hfa.params.map(it.part) == [0, 1, 2, 3, -1]
	mixed := arm64_placed('struct M { double value; uint64_t tag; };', 'struct M f(struct M m, double scale)', .aapcs64)
	assert mixed.params.map(it.loc.reg) == [134, 135, 170]
	assert mixed.result?.reg == 134
	full := arm64_placed('struct F { double a; double b; };', 'void f(double a, double b, double c, double d, double e, double f, double g, struct F h, double last)', .aapcs64)
	assert full.params[7].loc == analysis.Location{ kind: .stack, offset: 0 }
	assert full.params[8].loc == analysis.Location{ kind: .stack, offset: 8 }
	assert full.params[9].loc == analysis.Location{ kind: .stack, offset: 16 }
}

fn test_arm64_darwin_stack_packing_and_windows_variadic_floats() {
	declaration := 'void f(int a, int b, int c, int d, int e, int f, int g, int h, char i, char j, int k)'
	darwin := arm64_placed('', declaration, .darwin_arm64)
	assert darwin.params[8..].map(it.loc.offset) == [i64(0), 1, 4]
	linux := arm64_placed('', declaration, .aapcs64)
	assert linux.params[8..].map(it.loc.offset) == [i64(0), 8, 16]
	windows := arm64_placed('', 'void f(int a, double b, float c, ...)', .windows_arm64)
	assert windows.params.map(it.loc.reg) == [134, 135, 136]
}

fn test_arm64_quad_float_reserves_registers_and_aligned_stack_space() {
	registers := arm64_placed('', 'long double f(long double wide, double next, int n)', .aapcs64)
	assert registers.unplaced == ['wide']
	assert registers.params.map(it.loc.reg) == [172, 134]
	assert registers.result == none
	stack := arm64_placed('', 'void f(double a, double b, double c, double d, double e, double f, double g, double h, double before, long double wide, double after)', .aapcs64)
	assert stack.unplaced == ['wide']
	assert stack.params[8].loc == analysis.Location{ kind: .stack, offset: 0 }
	assert stack.params[9].loc == analysis.Location{ kind: .stack, offset: 32 }
	for abi in [ir.Abi.darwin_arm64, .windows_arm64] {
		native := arm64_placed('', 'long double f(long double value, double next)', abi)
		assert native.unplaced.len == 0
		assert native.params.map(it.loc.reg) == [170, 172]
		assert native.result?.reg == 170
	}
}

fn test_arm64_quad_hfa_reserves_vector_bank_without_integer_arguments() {
	header := 'struct Q { long double a; long double b; };'
	registers := arm64_placed(header, 'struct Q f(struct Q value, double next, int n)', .aapcs64)
	assert registers.unplaced == ['value']
	assert registers.params.map(it.loc.reg) == [174, 134]
	assert !registers.hidden_result
	assert registers.result == none
	stack := arm64_placed(header, 'void f(double a, double b, double c, double d, double e, double f, double g, struct Q value, double next, int n)', .aapcs64)
	assert stack.unplaced == ['value']
	assert stack.params[7].loc == analysis.Location{ kind: .stack, offset: 32 }
	assert stack.params[8].loc.reg == 134
}

fn test_arm64_homogeneous_union_counts_unique_members() {
	header := 'union U { float a; float b[2]; };'
	for abi in [ir.Abi.aapcs64, .darwin_arm64, .windows_arm64] {
		placed := arm64_placed(header, 'union U f(union U value, double next, int n)', abi)
		assert placed.params.map(it.loc.reg) == [170, 172, 174, 134]
		assert placed.result?.reg == 170
	}
}

fn test_windows_arm64_variadic_composite_can_cross_x7_stack_boundary() {
	header := 'struct Pair { uint64_t a; uint64_t b; };'
	declaration := 'void f(int a, int b, int c, int d, int e, int f, int g, struct Pair pair, int next, ...)'
	placed := arm64_placed(header, declaration, .windows_arm64)
	assert placed.params[7].loc.reg == 141
	assert placed.params[8].loc == analysis.Location{ kind: .stack, offset: 0 }
	assert placed.params[9].loc == analysis.Location{ kind: .stack, offset: 8 }
	assert placed.params[7].part == 0 && placed.params[8].part == 1
}

fn test_arm64_incomplete_argument_stops_unreliable_following_placement() {
	placed := arm64_placed('struct Unknown;', 'void f(int before, struct Unknown value, double next, int last)', .aapcs64)
	assert placed.params.len == 1 && placed.params[0].loc.reg == 134
	assert placed.unplaced == ['value', 'next', 'last']
}

fn arm64_store(mut memory map[u64]u8, address u64, value u64, bytes int) {
	for i in 0 .. bytes { memory[address + u64(i)] = u8(value >> (8 * i)) }
}

fn arm64_run_fixture(s &Session, name string, regs &[]u64, memory &map[u64]u8) !ir.EvalResult {
	index := s.select(&name, 0, false)!
	before := s.lifted(index, false)!
	assert before.abi == .aapcs64 && before.effects.len == 0
	original := ir.evaluate_with_memory(&before, regs, memory, 100000, ir.EvalOptions{}, &s.img)!
	mut after := before.clone()
	ir.optimize_with(mut after, &s.img)!
	ir.verify(&after)!
	optimized := ir.evaluate_with_memory(&after, regs, memory, 100000, ir.EvalOptions{}, &s.img)!
	assert original.return_value == optimized.return_value
	assert original.memory == optimized.memory
	for reg in 134 .. ir.register_count {
		if !ir.is_arithmetic_flag(reg) {
			assert original.registers[reg] == optimized.registers[reg]
		}
	}
	ast := ir.lower_ast(&after)!
	statement := ir.evaluate_ast_with_memory(&ast, regs, memory, 100000, &s.img)!
	assert statement.return_value == optimized.return_value
	assert statement.registers == optimized.registers
	assert statement.memory == optimized.memory
	return optimized
}

fn test_arm64_llvm_fixture_semantics_through_discovery_and_ssa() {
	path := os.join_path(@VMODROOT, 'tests', 'fixtures', 'arm64_fixture.elf')
	s := open(&path, &Options{ no_project: true, no_debug: true, libsig: LibsigOptions{ off: true } })!
	assert s.img.arch == .aarch64
	mut regs := []u64{len: ir.register_count}
	regs[165] = 0x200800
	mut memory := map[u64]u8{}
	regs[134] = 19
	regs[135] = 23
	assert arm64_run_fixture(&s, 'arm_add', &regs, &memory)!.return_value == 42
	regs[134] = u64(u32(-7))
	regs[135] = 3
	assert arm64_run_fixture(&s, 'arm_max', &regs, &memory)!.return_value == 3
	regs[134] = 0x100000
	regs[135] = 4
	for i, value in [u64(3), 5, 7, 11] { arm64_store(mut memory, 0x100000 + u64(8 * i), value, 8) }
	assert arm64_run_fixture(&s, 'arm_sum', &regs, &memory)!.return_value == 26
	for n in 0 .. 8 { regs[134 + n] = u64(n + 1) }
	arm64_store(mut memory, regs[165], 9, 8)
	assert arm64_run_fixture(&s, 'arm_nine', &regs, &memory)!.return_value == 45
	regs[170] = fbits.f64_bits(1.5)
	regs[172] = fbits.f64_bits(4.0)
	regs[174] = fbits.f64_bits(0.25)
	floating := arm64_run_fixture(&s, 'arm_float', &regs, &memory)!
	assert floating.registers[170] == fbits.f64_bits(6.25)
	arm64_store(mut memory, 0x402000, 41, 8)
	arm64_store(mut memory, 0x404000, 0x402000, 8)
	assert arm64_run_fixture(&s, 'arm_global_load', &regs, &memory)!.return_value == 41
	regs[134] = 0x100200
	regs[135] = 0x100000
	regs[136] = 0x100100
	for i in 0 .. 4 {
		arm64_store(mut memory, 0x100000 + u64(4 * i), u64(i + 1), 4)
		arm64_store(mut memory, 0x100100 + u64(4 * i), u64(10 * (i + 1)), 4)
	}
	vector := arm64_run_fixture(&s, 'arm_vector', &regs, &memory)!
	for i in 0 .. 4 {
		assert vector.memory[0x100200 + u64(4 * i)] == u8(11 * (i + 1))
	}
}
