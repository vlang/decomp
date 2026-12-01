// Copyright (c) 2026 fast-decomp and V decomp contributors. MIT license.
module pipeline

import ir

pub struct Verification implements IClone {
pub mut:
	structural        bool = true
	ast_structural    bool = true
	runs              int
	matched           int
	ast_matched       int
	trace_matched     int
	trace_limited     int
	trace_events      u64
	ast_trace_matched int
	ast_trace_limited int
	ast_trace_events  u64
	frame_matched     int
	frame_limited     int
	frame_skipped     int
	frame_events      int
	contract_valid    bool = true
	skipped           int
	skip_reasons      []string
	// Explicit assumptions are inputs to verification, not facts proved by it.
	assumptions []string
}

struct Attempt {
	success bool
	result  ir.EvalResult
	error   string
}

fn attempt(f &ir.Function, registers &[]u64, memory &map[u64]u8, immutable &ir.ConstMemory) Attempt {
	result := ir.evaluate_with_memory(f, registers, memory, 20000, ir.EvalOptions{}, immutable) or { return Attempt{ error: err.msg() } }
	return Attempt{ success: true, result: result }
}

fn attempt_ast(ast &ir.AstProgram, registers &[]u64, memory &map[u64]u8, immutable &ir.ConstMemory) Attempt {
	result := ir.evaluate_ast_with_memory(ast, registers, memory, 100000, immutable) or { return Attempt{ error: err.msg() } }
	return Attempt{ success: true, result: result }
}

struct RandomState {
mut:
	state u64
}

fn (mut random RandomState) next() u64 {
	random.state ^= random.state << 13
	random.state ^= random.state >> 7
	random.state ^= random.state << 17
	return random.state
}

fn skip_reason(message &string) string {
	if message.contains('call model') { return 'external call requires a model' }
	if message.starts_with('unknown effect') { return 'unsupported instruction' }
	if message.contains('step limit') { return 'execution step limit' }
	if message.starts_with('unmapped read') { return 'input memory is not mapped' }
	if message.contains('undefined') { return 'undefined machine value' }
	if message.starts_with('cannot execute') { return 'unresolved control flow or trap' }
	return 'matching machine trap'
}

// These bounded differential samples compare the lifted and simplified IR.
// They do not execute the input binary and are not a proof of equivalence.
// Unmodelled calls/unknown effects are reported as skipped, never as matches.
pub fn check_equivalence(before &ir.Function, after &ir.Function, runs int) !Verification {
	immutable := ir.ConstMemory(NoVerificationMemory{})
	return check_equivalence_with_memory(before, after, runs, &immutable)
}

struct NoVerificationMemory {}

fn (memory NoVerificationMemory) read_constant(_ u64, _ int) ?u64 { return none }

pub fn check_equivalence_with_memory(before &ir.Function, after &ir.Function, runs int, immutable &ir.ConstMemory) !Verification {
	ir.verify(before)!
	ir.verify(after)!
	ast := ir.lower_ast(after)!
	mut report := Verification{ runs: runs }
	trace := ir.check_equivalent(before, after, &ir.EquivOptions{
		runs:         runs
		entry_values: ir.default_environment(before.abi)
	}, immutable)!
	report.trace_matched = trace.runs - trace.step_limited
	report.trace_limited = trace.step_limited
	report.trace_events = trace.events
	statement_trace := ir.check_ast_equivalent(after, &ast, &ir.EquivOptions{
		runs:         runs
		entry_values: ir.default_environment(after.abi)
	}, immutable)!
	report.ast_trace_matched = statement_trace.runs - statement_trace.step_limited
	report.ast_trace_limited = statement_trace.step_limited
	report.ast_trace_events = statement_trace.events
	for seed in 0 .. runs {
		mut random := RandomState{ state: u64(0x9e3779b97f4a7c15) ^ before.address ^ u64(seed + 1) }
		mut regs := []u64{len: ir.register_count}
		for i in 0 .. regs.len { regs[i] = random.next() }
		for i in 0 .. regs.len { if ir.is_flag_register(i) { regs[i] &= 1 } }
		for reg, value in ir.default_environment(before.abi) { regs[reg] = value }
		regs[ir.stack_register(before.abi)] = 0x200800
		regs[ir.frame_register(before.abi)] = 0x200900
		mut memory := map[u64]u8{}
		for offset in 0 .. 4096 {
			memory[u64(0x200000 + offset)] = 0
			memory[u64(0x100000 + offset)] = 0
		}
		for i, reg in ir.argument_registers(before.abi) {
			regs[reg] = match seed % 8 {
				0 { u64(0) }
				1 { u64(1 + i) }
				2 { u64(0x100000 + i * 64) }
				3 { ~u64(0) }
				4 { u64(0x7fffffff) }
				5 { u64(0x80000000) }
				else { random.next() & 15 }
			}
		}
		left := attempt(before, &regs, &memory, immutable)
		right := attempt(after, &regs, &memory, immutable)
		statements := attempt_ast(&ast, &regs, &memory, immutable)
		if right.success && statements.success {
			if right.result.return_value != statements.result.return_value || right.result.stores != statements.result.stores || right.result.memory != statements.result.memory || right.result.registers != statements.result.registers || right.result.undefined_registers != statements.result.undefined_registers {
				return error('statement equivalence mismatch at 0x${before.address:x}, seed ${seed}')
			}
			report.ast_matched++
		} else if !right.error.contains('step limit') && !statements.error.contains('step limit') {
			if right.success != statements.success || right.error != statements.error {
				return error('statement equivalence mismatch at 0x${before.address:x}, seed ${seed}: IR=${right.error}, AST=${statements.error}')
			}
		}
		if left.success && right.success {
			if left.result.return_value != right.result.return_value || left.result.stores != right.result.stores || left.result.memory != right.result.memory {
				return error('IR equivalence mismatch at 0x${before.address:x}, seed ${seed}: return value or memory trace changed')
			}
			mut uncertain := false
			for reg in 0 .. ir.register_count {
				if ir.is_arithmetic_flag(reg) { continue } // arithmetic flags are not ABI results
				if left.result.undefined_registers[reg] || right.result.undefined_registers[reg] {
					uncertain = true
					continue
				}
				if left.result.registers[reg] != right.result.registers[reg] {
					return error('IR equivalence mismatch at 0x${before.address:x}, seed ${seed}: ${ir.register_name(reg)} changed')
				}
			}
			if uncertain {
				report.skipped++
				if 'undefined machine value' !in report.skip_reasons {
					report.skip_reasons << 'undefined machine value'
				}
			} else {
				report.matched++
			}
			continue
		}
		// A budget bounds IR steps, not machine instructions; an optimized loop
		// can finish within the budget when its original does not.
		if !left.error.contains('step limit') && !right.error.contains('step limit') && !left.error.contains('undefined') && !right.error.contains('undefined') {
			if left.success != right.success || left.error != right.error {
				return error('IR equivalence mismatch at 0x${before.address:x}, seed ${seed}: before=${left.error}, after=${right.error}')
			}
		}
		message := if left.error.len > 0 { left.error.clone() } else { right.error.clone() }
		reason := skip_reason(&message)
		if reason !in report.skip_reasons { report.skip_reasons << reason }
		report.skipped++
	}
	return report
}
