// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Result decisions and demand rules translated from interface/present.rs.
module analysis

import ir

fn returning_values(f &ir.Function, cfg &ir.Cfg, reg int) []int {
	mut out := []int{}
	for block in cfg.order {
		if f.blocks[block].term.kind != .ret { continue }
		value := snapshot_value(&f.blocks[block].register_out, reg)
		if value >= 0 { out << value }
	}
	return out
}

fn returned_marks(f &ir.Function, cfg &ir.Cfg, reg int) []bool {
	mut marks := []bool{len: f.insts.len}
	mut pending := returning_values(f, cfg, reg)
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 || marks[id] { continue }
		marks[id] = true
		if f.insts[id].op == .phi {
			for input in f.phis[int(f.insts[id].imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << input.value }
			}
		}
	}
	return marks
}

fn result_copy(op ir.Op) bool {
	return op in [.copy, .phi, .zext, .sext, .trunc, .extract, .insert, .concat]
}

fn result_leaf(op ir.Op) bool {
	return op in [.entry_reg, .get_reg, .call, .undef, .constant, .load]
}

fn computation_slice(f &ir.Function, cfg &ir.Cfg, roots &[]int, frame &FrameInfo, marks &Relevance) bool {
	mut pending := (*roots).clone()
	mut slice := []int{}
	mut inside := []bool{len: f.insts.len}
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 || inside[id] || marks.marked(id, relevant_semantic) || marks.marked(id, relevant_likely) || result_leaf(f.insts[id].op) || frame_address_value(frame, id) {
			continue
		}
		if slice.len >= 4096 { return true }
		inside[id] = true
		slice << id
		pending << f.value_operands(id)
	}
	mut steps := 0
	for id in slice {
		if result_copy(f.insts[id].op) { continue }
		mut feed := f.value_operands(id)
		mut seen := []int{}
		for feed.len > 0 {
			v := resolved(f, feed.pop())
			steps++
			if steps > 16384 { return true }
			if v < 0 || !inside[v] || v in seen { continue }
			if !result_copy(f.insts[v].op) { return true }
			seen << v
			feed << f.value_operands(v)
		}
	}
	_ = cfg
	return false
}

fn computed_result(f &ir.Function, cfg &ir.Cfg, frame &FrameInfo, marks &Relevance, reg int) bool {
	values := returning_values(f, cfg, reg)
	return computation_slice(f, cfg, &values, frame, marks)
}

fn float_result(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, reg int, strict bool) bool {
	mut pending := returning_values(f, cfg, reg)
	mut seen := []int{}
	mut found := false
	for block in cfg.order {
		if f.blocks[block].term.kind == .ret && snapshot_value(&f.blocks[block].register_out, reg) < 0 {
			return false
		}
		if f.blocks[block].term.kind == .tail_call {
			t := f.blocks[block].term
			callee := callee_view(ctx, t.address, t.target_address)
			if callee.contract.noreturn { continue }
			if callee.contract.result.kind != .value || callee.contract.result.reg != reg {
				return false
			}
			found = true
		}
	}
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 { return false }
		if id in seen { continue }
		if seen.len >= 64 { return false }
		seen << id
		i := f.insts[id]
		if i.op in [.copy, .zext, .trunc] {
			pending << i.a
			continue
		}
		if i.op == .insert && i.imm == 0 {
			pending << i.b
			continue
		}
		if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << input.value }
			}
			continue
		}
		if i.op in [.fadd, .fsub, .fmul, .fdiv, .fsqrt, .ffma, .fround, .fconvert, .sitofp] {
			found = true
			continue
		}
		if !strict && i.op in [.constant, .load] {
			found = true
			continue
		}
		call := projection_call(f, id)
		if call >= 0 {
			site := &f.calls[int(f.insts[call].imm)]
			callee := callee_view(ctx, f.insts[call].address, site.target)
			if callee.contract.result.kind == .value && callee.contract.result.reg == reg {
				found = true
				continue
			}
		}
		return false
	}
	return found
}

fn leftover_result(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, reg int) bool {
	mut pending := returning_values(f, cfg, reg)
	mut seen := []int{}
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 || id in seen { continue }
		if seen.len >= 64 { return false }
		seen << id
		i := f.insts[id]
		if i.op == .entry_reg && i.reg == reg { return true }
		if is_clobber(f, id, reg) { return true }
		call := projection_call(f, id)
		if call >= 0 && projection_register(f, id) == reg {
			site := &f.calls[int(f.insts[call].imm)]
			callee := callee_view(ctx, f.insts[call].address, site.target)
			if callee.kind != .unknown && callee.contract.result.kind == .void_ { return true }
		}
		if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << input.value }
			}
		}
	}
	for block in cfg.order {
		t := f.blocks[block].term
		if t.kind == .tail_call {
			callee := callee_view(ctx, t.address, t.target_address)
			if callee.kind != .unknown && callee.contract.result.kind == .void_ && !callee.contract.noreturn {
				return true
			}
		}
	}
	return false
}

fn round_width(bits int) int {
	return if bits <= 8 {
		8
	} else if bits <= 16 {
		16
	} else if bits <= 32 {
		32
	} else {
		64
	}
}

fn leaf_result_bits(f &ir.Function, ctx &InterfaceContext, value int, depth int) int {
	id := resolved(f, value)
	if id < 0 || depth >= 32 { return 64 }
	i := f.insts[id]
	if i.op in [.zext, .sext] { return round_width(f.insts[i.a].bits) }
	if i.op == .insert && i.imm == 0 { return round_width(f.insts[i.b].bits) }
	if i.op == .constant {
		if i.imm in ctx.strings { return 64 }
		return if i.imm < 0x10000 || (i.imm >= 0xffff0000 && i.imm >> 32 == 0) { 32 } else { 64 }
	}
	if i.op == .select {
		a := leaf_result_bits(f, ctx, i.b, depth + 1)
		b := leaf_result_bits(f, ctx, i.c, depth + 1)
		return if a > b { a } else { b }
	}
	call := projection_call(f, id)
	if call >= 0 {
		site := &f.calls[int(f.insts[call].imm)]
		callee := callee_view(ctx, f.insts[call].address, site.target)
		if callee.contract.result.reg == projection_register(f, id) && callee.contract.result.bits > 0 && callee.contract.result.bits <= 64 {
			return round_width(callee.contract.result.bits)
		}
	}
	return if i.bits < 64 { round_width(i.bits) } else { 64 }
}

fn presented_result_bits(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, reg int) int {
	mut pending := returning_values(f, cfg, reg)
	mut seen := []int{}
	mut bits := 0
	mut constants := 0
	mut small_constants := 0
	mut partial := false
	for block in cfg.order {
		t := f.blocks[block].term
		if t.kind != .tail_call { continue }
		callee := callee_view(ctx, t.address, t.target_address)
		if callee.contract.noreturn { continue }
		if callee.contract.result.reg != reg || callee.contract.result.bits <= 0 { return 64 }
		if callee.contract.result.bits > bits { bits = callee.contract.result.bits }
	}
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 || id in seen { continue }
		if seen.len >= 64 { return 64 }
		seen << id
		i := f.insts[id]
		if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << input.value }
			}
			continue
		}
		width := leaf_result_bits(f, ctx, id, 0)
		if i.op == .constant {
			if width > constants { constants = width }
			small := if width == 64 {
				64
			} else if i.imm <= 255 {
				8
			} else if i.imm <= 65535 {
				16
			} else {
				width
			}
			if small > small_constants { small_constants = small }
		} else {
			partial = partial || (i.op == .insert && i.imm == 0)
			if width > bits { bits = width }
		}
	}
	c := if partial { small_constants } else { constants }
	if c > bits { bits = c }
	return if bits > 0 { bits } else { 64 }
}

enum CallerSet {
	no
	yes
	beside_call
}

struct ResultWalk {
	value int
	block int
}

fn set_for_caller(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, marks &Relevance, reg int) CallerSet {
	mut pending := []ResultWalk{}
	mut seen := []int{}
	mut calls := false
	mut small := false
	mut others := false
	mut constants := []u64{}
	for block in cfg.order {
		if f.blocks[block].term.kind == .tail_call { calls = true }
		if f.blocks[block].term.kind == .ret {
			value := snapshot_value(&f.blocks[block].register_out, reg)
			if value >= 0 { pending << ResultWalk{value, block} }
		}
	}
	for pending.len > 0 {
		walk := pending.pop()
		mut id := resolved(f, walk.value)
		if id < 0 || id in seen { continue }
		if seen.len >= 64 { return .yes }
		seen << id
		mut unused := !marks.marked(id, relevant_semantic) && !marks.marked(id, relevant_likely)
		for f.insts[id].op in [.zext, .sext, .trunc] {
			id = resolved(f, f.insts[id].a)
			if id < 0 { break }
			unused = unused && !marks.marked(id, relevant_semantic) && !marks.marked(id, relevant_likely)
		}
		if id < 0 { continue }
		i := f.insts[id]
		call := projection_call(f, id)
		if i.op != .constant && changes_between(f, walk.block, if f.instruction_block(id) == walk.block {
			id
		} else {
			-1
		}, -1, reg) {
			return .yes
		}
		if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << ResultWalk{input.value, input.pred} }
			}
		} else if i.op == .entry_reg && i.reg != reg && i.reg in ir.argument_registers(f.abi) {
			return .yes
		} else if i.op in [.entry_reg, .undef] {
			continue
		} else if call >= 0 {
			source := projection_register(f, id)
			if source != reg {
				callee := callee_view(ctx, f.insts[call].address, f.calls[int(f.insts[call].imm)].target)
				if callee.contract.result.kind == .value && callee.contract.result.reg == source {
					return .yes
				}
			}
			calls = true
		} else if i.op == .constant {
			if unused { return .yes }
			small = small || i.imm <= 1
			if i.imm !in constants { constants << i.imm }
		} else if unused {
			return .yes
		} else {
			others = true
		}
	}
	if constants.len >= 2 { return .yes }
	if constants.len == 1 && calls { return .beside_call }
	if constants.len == 1 && small {
		return if others { CallerSet.beside_call } else { CallerSet.yes }
	}
	return .no
}

fn declared_result(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext) ?ResultShape {
	if f.observed_returns.len == 0 { return none }
	reg := f.observed_returns[0]
	mut returns := false
	for block in cfg.order {
		kind := f.blocks[block].term.kind
		if kind in [.tail_call, .indirect_jump, .invalid] { return none }
		if kind != .ret { continue }
		if snapshot_value(&f.blocks[block].register_out, reg) < 0 { return none }
		returns = true
	}
	if !returns { return none }
	return ResultShape{ kind: .value, reg: reg, bits: presented_result_bits(f, cfg, ctx, reg) }
}

fn decide_result(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, frame &FrameInfo, exits &ContractExits, marks &Relevance, mut out FunctionInterface) {
	int_result := ir.result_register(f.abi)
	vec_result := ir.vector_result_register(f.abi)
	mut result := FunctionResult{}
	mut beside := false
	if ctx.has_own {
		result.shape = ctx.own.result
		result.shape.evidence = if ctx.own.asserted { .asserted } else { ctx.own.evidence }
		result.from_prototype = true
	} else if declared := declared_result(f, cfg, ctx) {
		result.shape = declared
		result.from_prototype = true
	} else if exits.exits.len > 0 {
		integer := exits.value_everywhere.contains(int_result)
		vector := exits.value_everywhere.contains(vec_result)
		leftover := integer && leftover_result(f, cfg, ctx, int_result)
		mut reg := -1
		if leftover {
			if vector && float_result(f, cfg, ctx, vec_result, false) { reg = vec_result }
		} else if integer && !vector {
			reg = int_result
		} else if vector && !integer {
			reg = vec_result
		} else if integer && vector {
			out.notes << 'integer and vector result registers both written at every exit'
			reg = if float_at_every_exit(f, vec_result) && leftover_at_every_exit(f, int_result) {
				vec_result
			} else {
				int_result
			}
			if computed_result(f, cfg, frame, marks, vec_result) && !computed_result(f, cfg, frame, marks, int_result) {
				reg = vec_result
			}
		}
		if reg >= 0 {
			result.shape = ResultShape{ kind: .value, reg: reg, bits: presented_result_bits(f, cfg, ctx, reg), evidence: .likely, forwarded: exits.forwarded.contains(reg) }
			if reg == int_result {
				set := set_for_caller(f, cfg, ctx, marks, reg)
				result.shape.weak = set == .no
				beside = set == .beside_call
			}
		} else if exits.void_somewhere.contains(int_result) && exits.void_somewhere.contains(vec_result) {
			result.shape.kind = .void_
		} else if leftover {
			if computed_result(f, cfg, frame, marks, int_result) || computed_result(f, cfg, frame, marks, vec_result) {
				result.shape = ResultShape{ kind: .value, reg: int_result, bits: presented_result_bits(f, cfg, ctx, int_result), evidence: .likely, forwarded: exits.forwarded.contains(int_result) }
			} else {
				result.shape = ResultShape{ kind: .void_, evidence: .likely }
			}
		}
	}
	if result.shape.kind == .value && result.shape.evidence == .likely && !result.from_prototype {
		reg := result.shape.reg
		mine := if reg == vec_result {
			ctx.result_demand.vector_result
		} else {
			ctx.result_demand.int_result
		}
		other_demand := if reg == vec_result {
			ctx.result_demand.int_result
		} else {
			ctx.result_demand.vector_result
		}
		other := if reg == vec_result { int_result } else { vec_result }
		computed := computed_result(f, cfg, frame, marks, int_result) || computed_result(f, cfg, frame, marks, vec_result)
		if mine == .unused && other_demand == .used_proven && exits.value_everywhere.contains(other) && computed_result(f, cfg, frame, marks, other) {
			result.shape.reg = other
			result.shape.bits = presented_result_bits(f, cfg, ctx, other)
			result.shape.weak = false
			result.shape.forwarded = exits.forwarded.contains(other)
			result.by_demand = true
		} else if mine == .used_proven && !result.shape.weak {
			result.shape.evidence = .proven
			result.by_demand = true
		} else if mine in [.used, .used_proven] && result.shape.weak {
			result.by_demand = true
		} else if !computed && ((mine == .unused && beside) || (result.shape.weak && (mine == .unused || (mine == .unknown && ctx.weak_unread_void))) || (mine == .unused && !ctx.weak_unread_void)) {
			result.by_demand = mine == .unused
			if result.shape.weak {
				result.candidate = result.shape
				result.has_candidate = true
			}
			result.shape.kind = .void_
			result.shape.weak = false
		}
		if result.shape.kind == .value && result.shape.evidence == .likely {
			if computed_result(f, cfg, frame, marks, other) {
				result.also = other
				out.notes << 'both result registers hold computations for the caller'
			}
			if ir.is_integer_register(result.shape.reg) && result.shape.bits < 64 {
				mut bases := []int{}
				returned := returned_marks(f, cfg, result.shape.reg)
				for id, marked in returned {
					if marked && f.insts[id].op == .insert { bases << f.insts[id].a }
				}
				if computation_slice(f, cfg, &bases, frame, marks) { result.shape.bits = 64 }
			}
		}
	}
	result.unused_voids = beside && result.shape.kind == .value && result.shape.evidence == .likely
	out.result = result
}
