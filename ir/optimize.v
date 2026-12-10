// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// SSA simplification driver, adapted from fd-opt/src/simplify/mod.rs.
module ir

pub enum RuleKind {
	const_fold
	algebra
	width
	compare
	select
	division
	cse
	dce
	parameter
	control_flow
	trap
	call
}

pub struct SimplifyStats {
pub mut:
	rounds            int
	visits            u64
	control_flow_runs int
	parameter_runs    int
	cse_runs          int
	fired             [12]u64
	loads_folded      int
	calls_made_direct int
}

pub interface ConstMemory {
	read_constant(address u64, bits int) ?u64
}

struct EmptyConstMemory {}

fn (memory EmptyConstMemory) read_constant(address u64, bits int) ?u64 { return none }

// optimize builds global SSA, simplifies to a fixed point, and preserves every
// observable register write, memory effect and possible arithmetic trap.
pub fn optimize(mut f Function) ! {
	memory := ConstMemory(EmptyConstMemory{})
	optimize_with(mut f, &memory)!
}

// optimize_with additionally folds loads whose final runtime bytes are proved
// immutable by memory. The same facts make indirect call targets direct.
pub fn optimize_with(mut f Function, memory &ConstMemory) !SimplifyStats {
	entry_values := map[int]u64{}
	return optimize_with_entry_values(mut f, memory, &entry_values)
}

// A pipeline may supply entry facts guaranteed by its calling convention.
// They apply only to initial register reads: explicit writes still take effect.
// The generic optimizer leaves initial state unconstrained for machine tests.
pub fn optimize_with_entry_values(mut f Function, memory &ConstMemory, entry_values &map[int]u64) !SimplifyStats {
	verify(f)!
	if f.form == .registers {
		forward_registers(mut f)
		build_ssa_with(mut f, entry_values)!
	}
	mut stats := SimplifyStats{}
	mut clock := new_simplify_clock(f)
	mut cfg := control_flow(f)
	for {
		stats.rounds++
		if stats.rounds > 1024 { return error('optimizer did not converge') }
		before := clock.edits
		if clock.cfg_dirty {
			stats.control_flow_runs++
			if simplify_control_flow(mut f) {
				stats.fired[int(RuleKind.control_flow)]++
				clock.observe(f)
			}
			resolve_all_copies(mut f)
			clock.observe(f)
			cfg = control_flow(f)
			clock.cfg_dirty = false
		}
		mut users := f.value_uses()
		mut counts := users.map(it.len)
		mut queued := []bool{len: f.insts.len}
		mut work := clock.seed(f, &cfg, stats.rounds == 1)
		for id in work { queued[id] = true }
		for work.len > 0 {
			id := work.pop()
			queued[id] = false
			if f.insts[id].op == .nop { continue }
			stats.visits++
			clock.stamp[id] = clock.edits
			before_len := f.insts.len
			old := f.insts[id]
			old_operands := f.value_operands(id)
			mut current := old
			if current.a >= 0 { current.a = f.resolve_value(current.a) }
			if current.b >= 0 { current.b = f.resolve_value(current.b) }
			if current.c >= 0 { current.c = f.resolve_value(current.c) }
			f.insts[id] = current
			rewritten, kind := simplify_one(mut f, id, &counts)
			f.insts[id] = rewritten
			if rewritten != old {
				clock.edits++
				clock.touch(id)
				clock.cse_clean = false
				stats.fired[int(kind)]++
				for operand in old_operands {
					index := users[operand].index(id)
					if index >= 0 {
						users[operand].delete(index)
						counts[operand]--
					}
				}
			}
			for f.insts.len > users.len {
				users << []int{}
				counts << 0
				queued << false
				clock.epoch << clock.edits
				clock.stamp << 0
			}
			if rewritten != old {
				for operand in f.value_operands(id) {
					users[operand] << id
					counts[operand]++
				}
				for user in users[id] {
					if user >= 0 {
						clock.touch(user)
						if !queued[user] {
							work << user
							queued[user] = true
						}
					}
				}
				for operand in old_operands {
					if counts[operand] == 0 || (counts[operand] == 1 && use_sensitive(f.insts[operand].op)) {
						clock.touch(operand)
						if !queued[operand] {
							work << operand
							queued[operand] = true
						}
						for user in users[operand] {
							if user >= 0 && !queued[user] {
								clock.touch(user)
								work << user
								queued[user] = true
							}
						}
					}
				}
				if !queued[id] {
					work << id
					queued[id] = true
				}
			}
			for new_id in before_len .. f.insts.len {
				clock.edits++
				clock.touch(new_id)
				for operand in f.value_operands(new_id) {
					users[operand] << new_id
					counts[operand]++
				}
				if !queued[new_id] {
					work << new_id
					queued[new_id] = true
				}
			}
		}
		resolve_all_copies(mut f)
		clock.observe(f)
		if clock.memory_at != clock.edits {
			if fold_constant_memory(mut f, memory, mut stats) { clock.observe(f) }
			if prune_clobbered_call_reads(mut f) {
				stats.fired[int(RuleKind.call)]++
				clock.observe(f)
			}
			clock.memory_at = clock.edits
		}
		if clock.params_dirty {
			stats.parameter_runs++
			if simplify_phis(mut f) {
				stats.fired[int(RuleKind.parameter)]++
				resolve_all_copies(mut f)
				clock.observe(f)
			}
			clock.params_dirty = false
		}
		if clock.sink_at != clock.edits {
			sink_started := clock.edits
			if sink_conditions(mut f) {
				stats.fired[int(RuleKind.compare)]++
				resolve_all_copies(mut f)
				clock.observe(f)
			}
			if narrow_phi_webs(mut f) {
				stats.fired[int(RuleKind.width)]++
				resolve_all_copies(mut f)
				clock.observe(f)
			}
			clock.sink_at = sink_started
		}
		if clock.cse_at != clock.edits {
			if !clock.cse_clean || clock.cfg_dirty {
				stats.cse_runs++
				eliminated := common_subexpressions(mut f)
				if eliminated > 0 {
					stats.fired[int(RuleKind.cse)] += u64(eliminated)
					resolve_all_copies(mut f)
					clock.observe(f)
				}
			}
			clock.cse_clean = true
			clock.cse_at = clock.edits
		}
		if clock.dce_at != clock.edits {
			dce_started := clock.edits
			live_before := live_instruction_count(f)
			remove_safe_dead_divisions(mut f)
			remove_dead_values(mut f)
			dead := live_before - live_instruction_count(f)
			if dead > 0 {
				stats.fired[int(RuleKind.dce)] += u64(dead)
				clock.observe(f)
			}
			clock.dce_at = dce_started
		}
		if clock.edits == before { break }
	}
	f.infer_parameters()
	verify(f)!
	return stats
}

fn live_instruction_count(f &Function) int {
	mut count := 0
	for i in f.insts { if i.op != .nop { count++ } }
	return count
}

fn fold_pure(f &Function, id int) Inst {
	i := f.insts[id]
	if !i.op.is_pure() || i.op.is_float() || i.op.arity() == 0 { return i }
	mut constants := true
	for j in 0 .. i.op.arity() { if f.insts[i.operand(j)].op != .constant { constants = false } }
	if constants {
		a := if i.a >= 0 { f.insts[i.a].imm } else { u64(0) }
		b := if i.b >= 0 { f.insts[i.b].imm } else { u64(0) }
		c := if i.c >= 0 { f.insts[i.c].imm } else { u64(0) }
		a_bits := if i.a >= 0 { f.insts[i.a].bits } else { i.bits }
		b_bits := if i.b >= 0 { f.insts[i.b].bits } else { i.bits }
		if value := eval_scalar(i.op, i.bits, a, b, c, a_bits, b_bits, i.imm) {
			return as_constant(i, value)
		}
	}
	if i.op in [.band, .bor, .bxor, .shl, .lshr, .ashr, .mul] {
		if f.insts[i.a].op == .constant || f.insts[i.b].op == .constant {
			if value := known_bits(f, id).constant() { return as_constant(i, value) }
		}
	}
	return i
}

fn simplify_one(mut f Function, id int, uses &[]int) (Inst, RuleKind) {
	i := f.insts[id]
	if i.op == .intrinsic_result {
		token := f.insts[i.a]
		site := &f.intrinsics[int(token.imm)]
		mut args := []u64{cap: site.args.len}
		for value in site.args {
			if f.insts[value].op != .constant { return i, .const_fold }
			args << f.insts[value].imm
		}
		if site.pure {
			if results := eval_intrinsic(&site.name, &args) {
				if i.imm < u64(results.len) {
					return as_constant(i, results[int(i.imm)]), .const_fold
				}
			}
		}
		return i, .const_fold
	}
	if i.op == .constant { return as_constant(i, i.imm), .const_fold }
	if !i.op.is_pure() || i.op in [.undef, .entry_reg, .phi, .copy] { return i, .algebra }
	folded := fold_pure(f, id)
	if folded != i { return folded, .const_fold }
	mut rewritten := i
	mut kind := RuleKind.algebra
	match i.op {
		.add, .sub, .mul, .mul_hi_u, .mul_hi_s, .neg, .bit_not, .band, .bor, .bxor {
			rewritten = simplify_arithmetic(mut f, id, uses)
		}
		.shl, .lshr, .ashr, .rol, .ror, .bswap { rewritten = simplify_shift(mut f, id) }
		.zext, .sext, .trunc, .extract, .insert, .concat {
			rewritten = simplify_width(mut f, id, uses)
			kind = .width
		}
		.eq, .ne, .ult, .ule, .ugt, .uge, .slt, .sle, .sgt, .sge, .add_carry, .add_overflow,
		.sub_borrow, .sub_overflow {
			rewritten = simplify_comparison(mut f, id)
			kind = .compare
		}
		.select {
			rewritten = simplify_select(mut f, id)
			kind = .select
		}
		.udiv, .sdiv, .urem, .srem, .udiv_wide, .sdiv_wide, .urem_wide, .srem_wide {
			rewritten = simplify_division(mut f, id)
			kind = .division
		}
		else { rewritten = simplify_identity(f, i) }
	}
	if rewritten != i { return rewritten, kind }
	if i.bits == 1 {
		rewritten = simplify_condition(mut f, id)
		if rewritten != i { return rewritten, .compare }
	}
	if i.op in [.add, .sub, .ashr] {
		rewritten = simplify_power_division(mut f, id)
		if rewritten != i { return rewritten, .division }
	}
	if i.op in [.add, .sub, .ashr, .lshr, .trunc, .extract, .mul_hi_u] {
		rewritten = simplify_magic_division(mut f, id)
		if rewritten != i { return rewritten, .division }
	}
	return i, kind
}

fn fold_constant_memory(mut f Function, memory &ConstMemory, mut stats SimplifyStats) bool {
	mut changed := false
	for id in 0 .. f.insts.len {
		i := f.insts[id]
		if i.op != .load || i.bits % 8 != 0 { continue }
		address := konst(f, i.a) or { continue }
		value := memory.read_constant(address, i.bits) or { continue }
		f.insts[id] = as_constant(i, value)
		stats.loads_folded++
		stats.fired[int(RuleKind.const_fold)]++
		changed = true
	}
	for sid in 0 .. f.calls.len {
		if f.calls[sid].target != 0 || f.calls[sid].indirect < 0 { continue }
		value := f.resolve_value(f.calls[sid].indirect)
		if f.insts[value].bits != 64 { continue }
		target := konst(f, value) or { continue }
		f.calls[sid].target = target
		f.calls[sid].indirect = -1
		stats.calls_made_direct++
		changed = true
	}
	return changed
}

fn prune_clobbered_call_reads(mut f Function) bool {
	mut changed := false
	for sid in 0 .. f.calls.len {
		if f.calls[sid].args.len != f.calls[sid].arg_regs.len { continue }
		mut args := []int{}
		mut regs := []int{}
		for j, value in f.calls[sid].args {
			i := f.insts[value]
			reg := f.calls[sid].arg_regs[j]
			if i.op == .undef && i.undef_kind == .clobber && i.reg == reg {
				changed = true
				continue
			}
			args << value
			regs << reg
		}
		f.calls[sid].args = args
		f.calls[sid].arg_regs = regs
	}
	return changed
}

fn remove_safe_dead_divisions(mut f Function) {
	users := f.value_uses()
	for id in 0 .. f.insts.len {
		if users[id].len == 0 && (division_cannot_trap(f, id) || repeated_division_trap(f, id)) {
			f.insts[id].op = .nop
		}
	}
}

fn resolve_copy(f &Function, value int) int {
	mut id := value
	for _ in 0 .. f.insts.len {
		if id < 0 || id >= f.insts.len || f.insts[id].op != .copy { break }
		id = f.insts[id].a
	}
	return id
}

fn forward_registers(mut f Function) {
	for bid in 0 .. f.blocks.len {
		mut values := []int{len: register_count, init: -1}
		mut writes := []int{len: register_count, init: -1}
		for pos in 0 .. f.blocks[bid].instructions.len {
			id := f.blocks[bid].instructions[pos]
			inst := f.insts[id]
			if inst.op == .get_reg && values[inst.reg] >= 0 {
				source := values[inst.reg]
				if f.insts[source].bits == inst.bits {
					f.insts[id] = as_copy(inst, source)
				} else if f.insts[source].bits > inst.bits {
					f.insts[id] = Inst{ ...inst, op: .trunc, a: source }
				}
			} else if inst.op == .get_reg {
				values[inst.reg] = id
			} else if inst.op == .set_reg {
				if writes[inst.reg] >= 0 { f.insts[writes[inst.reg]].op = .nop }
				values[inst.reg] = inst.a
				writes[inst.reg] = id
			} else if inst.op == .unknown {
				for reg in f.effects[int(inst.imm)].writes { values[reg] = -1 }
				for reg in 0 .. register_count { writes[reg] = -1 }
			} else if inst.op == .call {
				// A missing write summary means the calling convention's volatile set.
				for reg in f.calls[int(inst.imm)].written_registers(f.abi) { values[reg] = -1 }
				for reg in 0 .. register_count { writes[reg] = -1 }
			} else if inst.op.may_trap() {
				for reg in 0 .. register_count { writes[reg] = -1 }
			}
		}
	}
}

fn as_constant(inst Inst, value u64) Inst {
	return Inst{ ...inst, op: .constant, imm: value & width_mask(inst.bits), a: -1, b: -1, c: -1, reg: -1 }
}

fn as_copy(inst Inst, source int) Inst {
	return Inst{ ...inst, op: .copy, a: source, b: -1, c: -1, imm: 0, reg: -1 }
}

fn simplify_identity(f &Function, inst Inst) Inst {
	a_const := inst.a >= 0 && f.insts[inst.a].op == .constant
	b_const := inst.b >= 0 && f.insts[inst.b].op == .constant
	a := if a_const { f.insts[inst.a].imm } else { u64(0) }
	b := if b_const { f.insts[inst.b].imm } else { u64(0) }
	if inst.op in [.add, .bor, .bxor] {
		if b_const && b == 0 { return as_copy(inst, inst.a) }
		if a_const && a == 0 { return as_copy(inst, inst.b) }
	}
	if inst.op in [.sub, .shl, .lshr, .ashr, .rol, .ror] && b_const && b == 0 {
		return as_copy(inst, inst.a)
	}
	if inst.op == .mul {
		if (a_const && a == 0) || (b_const && b == 0) { return as_constant(inst, 0) }
		if a_const && a == 1 { return as_copy(inst, inst.b) }
		if b_const && b == 1 { return as_copy(inst, inst.a) }
	}
	if inst.op == .band {
		if (a_const && a == 0) || (b_const && b == 0) { return as_constant(inst, 0) }
		if a_const && a == width_mask(inst.bits) { return as_copy(inst, inst.b) }
		if b_const && b == width_mask(inst.bits) { return as_copy(inst, inst.a) }
	}
	if inst.a >= 0 && inst.a == inst.b {
		if inst.op in [.sub, .bxor, .ne, .ult, .ugt, .slt, .sgt] { return as_constant(inst, 0) }
		if inst.op in [.eq, .ule, .uge, .sle, .sge] { return as_constant(inst, 1) }
		if inst.op in [.band, .bor, .umin, .umax, .smin, .smax] { return as_copy(inst, inst.a) }
	}
	if inst.op == .select {
		if a_const { return as_copy(inst, if a & 1 != 0 { inst.b } else { inst.c }) }
		if inst.b == inst.c { return as_copy(inst, inst.b) }
	}
	if inst.op in [.zext, .sext, .trunc] && f.insts[inst.a].bits == inst.bits {
		return as_copy(inst, inst.a)
	}
	if (inst.op == .udiv || (inst.op == .sdiv && inst.bits > 1)) && b_const && b == 1 {
		return as_copy(inst, inst.a)
	}
	if (inst.op == .urem || (inst.op == .srem && inst.bits > 1)) && b_const && b == 1 {
		return as_constant(inst, 0)
	}
	return inst
}

fn remove_dead_values(mut f Function) {
	mut needed := []bool{len: f.insts.len}
	mut pending := []int{}
	for id, inst in f.insts {
		if inst.op != .nop && ((!f.instruction_is_pure(id) && inst.op != .get_reg) || f.instruction_may_trap(id)) {
			pending << id
		}
	}
	for block in f.blocks {
		// Every exit register is an input to interface recovery. In particular,
		// a return's merged XMM value may be used only by this snapshot: the
		// branch-local set_reg instructions do not keep its phi alive.
		if block.term.kind in [.ret, .tail_call] {
			for value in block.register_out { if value >= 0 { pending << value } }
		} else if block.term.kind == .ret {
			for reg in f.observed_returns {
				if reg >= 0 && reg < block.register_out.len && block.register_out[reg] >= 0 {
					pending << block.register_out[reg]
				}
			}
		}
		if block.term.kind == .tail_call && block.term.site >= 0 {
			pending << f.calls[block.term.site].args
			if f.calls[block.term.site].indirect >= 0 {
				pending << f.calls[block.term.site].indirect
			}
		}
		if block.term.cond >= 0 { pending << block.term.cond }
		if block.term.value >= 0 { pending << block.term.value }
		if block.term.kind !in [.jump, .branch, .unreachable] && block.register_out.len > stack_register(f.abi) && block.register_out[stack_register(f.abi)] >= 0 {
			pending << block.register_out[stack_register(f.abi)]
		}
	}
	for pending.len > 0 {
		id := pending.pop()
		if needed[id] { continue }
		needed[id] = true
		inst := f.insts[id]
		for operand in f.value_operands(id) { pending << operand }
	}
	for id in 0 .. f.insts.len {
		if !needed[id] { f.insts[id].op = .nop }
	}
	// Non-exit analysis snapshots remain metadata. A value removed as dead no
	// longer supplies a proof about a register's contents.
	for bid in 0 .. f.blocks.len {
		for reg, value in f.blocks[bid].register_out {
			if value >= 0 && f.insts[value].op == .nop { f.blocks[bid].register_out[reg] = -1 }
		}
	}
	for sid in 0 .. f.calls.len {
		for reg, value in f.calls[sid].state {
			if value >= 0 && f.insts[value].op == .nop { f.calls[sid].state[reg] = -1 }
		}
	}
	for sid in 0 .. f.effects.len {
		for reg, value in f.effects[sid].state {
			if value >= 0 && f.insts[value].op == .nop { f.effects[sid].state[reg] = -1 }
		}
	}
}
