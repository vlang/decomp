// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Bit-demand marking translated from fd-analysis/src/interface/reads.rs.
module analysis

import ir

const relevant_sound = u8(1)
const relevant_semantic = u8(2)
const relevant_result = u8(4)
const relevant_likely = u8(8)

struct Relevance {
mut:
	marks   []u8
	masks   []u64
	current u8
	work    []int
}

fn relevance_for(f &ir.Function) Relevance {
	return Relevance{ marks: []u8{len: f.insts.len}, masks: []u64{len: f.insts.len} }
}

fn (marks &Relevance) marked(value int, bit u8) bool {
	return value >= 0 && value < marks.marks.len && (marks.marks[value] & bit != 0 || (marks.current == bit && marks.masks[value] != 0))
}

fn (mut marks Relevance) finish() {
	for index, mask in marks.masks { if mask != 0 { marks.marks[index] |= marks.current } }
}

fn (mut marks Relevance) select_mark(bit u8) {
	if marks.current == bit { return }
	marks.finish()
	for index in 0 .. marks.masks.len { marks.masks[index] = 0 }
	marks.current = bit
}

fn (mut marks Relevance) demand(value int, mask u64) {
	if value < 0 || value >= marks.masks.len || mask == 0 { return }
	if marks.masks[value] | mask != marks.masks[value] {
		marks.masks[value] |= mask
		marks.work << value
	}
}

fn (mut marks Relevance) push(value int, bit u8, bits int) {
	marks.select_mark(bit)
	marks.demand(value, ir.width_mask(bits))
}

fn (mut marks Relevance) args(f &ir.Function, value int, bit u8) {
	for operand in f.value_operands(value) { marks.push(operand, bit, 64) }
}

fn (mut marks Relevance) propagate(f &ir.Function, cfg &ir.Cfg, bit u8) {
	marks.select_mark(bit)
	for marks.work.len > 0 {
		id := marks.work.pop()
		i := f.insts[id]
		mask := marks.masks[id] & ir.width_mask(i.bits)
		if i.op == .phi {
			if bit != relevant_likely {
				for input in f.phis[int(i.imm)].inputs {
					if cfg.rank[input.pred] >= 0 { marks.demand(input.value, mask) }
				}
			}
			continue
		}
		if !f.instruction_is_pure(id) { continue }
		match i.op {
			.copy, .trunc { marks.demand(i.a, mask) }
			.zext { marks.demand(i.a, mask & ir.width_mask(f.insts[i.a].bits)) }
			.sext {
				width := f.insts[i.a].bits
				sign := if width > 0 && mask & ~ir.width_mask(width) != 0 {
					u64(1) << (width - 1)
				} else {
					u64(0)
				}
				marks.demand(i.a, (mask & ir.width_mask(width)) | sign)
			}
			.extract { marks.demand(i.a, if i.imm >= 64 { u64(0) } else { mask << i.imm }) }
			.insert {
				field := if i.imm >= 64 {
					u64(0)
				} else {
					ir.width_mask(f.insts[i.b].bits) << i.imm
				}
				marks.demand(i.a, mask & ~field)
				marks.demand(i.b, if i.imm >= 64 { u64(0) } else { (mask & field) >> i.imm })
			}
			.concat {
				width := f.insts[i.b].bits
				marks.demand(i.b, mask & ir.width_mask(width))
				marks.demand(i.a, if width >= 64 { u64(0) } else { mask >> width })
			}
			.band, .bor, .bxor, .bit_not {
				for value in f.value_operands(id) { marks.demand(value, mask) }
			}
			.add, .sub, .mul, .neg, .shl {
				mut top := 0
				for pos in 0 .. 64 { if mask >> pos != 0 { top = pos + 1 } }
				for pos, value in f.value_operands(id) {
					marks.demand(value, if i.op == .shl && pos == 1 {
						~u64(0)
					} else {
						ir.width_mask(top)
					})
				}
			}
			else {
				for value in f.value_operands(id) { marks.demand(value, ~u64(0)) }
			}
		}
	}
	marks.finish()
}

fn (mut marks Relevance) returned(f &ir.Function, cfg &ir.Cfg, value int, reg int) {
	mut pending := [value]
	mut seen := []int{}
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 || id in seen { continue }
		seen << id
		i := f.insts[id]
		if i.op == .entry_reg && i.reg == reg { continue }
		if i.op == .phi && seen.len < 64 {
			for input in f.phis[int(i.imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << input.value }
			}
		} else {
			marks.push(id, relevant_sound, 64)
		}
	}
}

fn callee_read_bits(f &ir.Function, ctx &InterfaceContext, callee CalleeView, reg int) int {
	if callee.kind == .summary && (callee.lifted || callee.opaque) {
		return callee.contract.read_bits(f.abi, reg)
	}
	if callee.kind == .prototype && callee.lifted {
		proto := callee_prototype(ctx, callee)
		for param in proto.params {
			if param.loc.kind != .register || param.loc.reg != reg { continue }
			if proto.asserted { return param.bits }
			if param.class == .int_ && ir.is_integer_register(reg) {
				return if param.bits < 32 {
					32
				} else if param.bits > 64 {
					64
				} else {
					param.bits
				}
			}
			if param.class == .float_ && ir.is_vector_register(reg) && param.bits in [
				32,
				64,
			] {
				return param.bits
			}
		}
	}
	return 64
}

fn common_relevance(f &ir.Function, cfg &ir.Cfg, bit u8, mut marks Relevance) {
	for block in cfg.order {
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if i.op in [.load, .store, .trap_if, .udiv, .urem, .sdiv, .srem, .udiv_wide, .urem_wide,
				.sdiv_wide, .srem_wide] {
				marks.args(f, id, bit)
			} else if i.op == .intrinsic && (bit == relevant_sound || !f.instruction_is_pure(id)) {
				marks.args(f, id, bit)
			} else if i.op == .unknown {
				effect := &f.effects[int(i.imm)]
				for reg in effect.reads { marks.push(snapshot_value(&effect.state, reg), bit, 64) }
			}
		}
		t := f.blocks[block].term
		if t.kind == .branch {
			marks.push(t.cond, bit, 1)
		} else if t.kind == .indirect_jump {
			marks.push(t.value, bit, 64)
		}
	}
}

fn sound_relevance(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, frame &FrameInfo, exits &ContractExits, mut marks Relevance) (RegisterSet, u32) {
	common_relevance(f, cfg, relevant_sound, mut marks)
	for block in cfg.order {
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if i.op != .call { continue }
			site := &f.calls[int(i.imm)]
			callee := callee_view(ctx, i.address, site.target)
			marks.push(site.indirect, relevant_sound, 64)
			for pos, value in site.args {
				reg := site.arg_regs[pos]
				v := resolved(f, value)
				if callee.kind == .summary && !callee.contract.reads.contains(reg) && callee.contract.params.registers(callee.contract.effective_abi(f.abi)).contains(reg) && v >= 0 && f.insts[v].op == .entry_reg && f.insts[v].reg == reg {
					continue
				}
				marks.push(value, relevant_sound, callee_read_bits(f, ctx, callee, reg))
			}
		}
		t := f.blocks[block].term
		state := &f.blocks[block].register_out
		if t.kind == .ret {
			marks.push(snapshot_value(state, ir.stack_register(f.abi)), relevant_sound, 64)
			for reg in exits.writes.registers() {
				marks.returned(f, cfg, snapshot_value(state, reg), reg)
			}
			for reg in f.observed_returns {
				marks.push(snapshot_value(state, reg), relevant_sound, 64)
			}
			// Hand-built IR may return a value without an architectural write.
			if snapshot_value(state, ir.result_register(f.abi)) < 0 {
				marks.push(t.value, relevant_sound, 64)
			}
		} else if t.kind == .tail_call {
			reads, preserves, _ := tail_sets(f, ctx, block)
			callee := callee_view(ctx, t.address, t.target_address)
			marks.push(t.value, relevant_sound, 64)
			for reg in 0 .. ir.register_count {
				value := snapshot_value(state, reg)
				returned := (preserves.contains(reg) || callee.opaque) && exits.writes.contains(reg)
				if reg == ir.stack_register(f.abi) || reads.contains(reg) {
					marks.push(value, relevant_sound, if returned {
						64
					} else {
						callee_read_bits(f, ctx, callee, reg)
					})
				} else if returned {
					marks.returned(f, cfg, value, reg)
				}
			}
		} else if t.kind in [.indirect_jump, .invalid] {
			for value in *state { marks.push(value, relevant_sound, 64) }
		}
	}
	marks.propagate(f, cfg, relevant_sound)
	mut reads := RegisterSet{}
	mut widths := [16]u64{}
	for id, i in f.insts {
		if i.op != .entry_reg { continue }
		if marks.marked(id, relevant_sound) { reads.insert(i.reg) }
		slot := argument_slot(f.abi, i.reg)
		if slot >= 0 && slot < 16 { widths[slot] |= marks.masks[id] }
	}
	if exits.has_indirect {
		for reg in ir.candidate_argument_registers(f.abi) { reads.insert(reg) }
	}
	written := if ctx.has_written { ctx.written } else { written_registers(f) }
	for block in cfg.order {
		if f.blocks[block].term.kind != .tail_call { continue }
		tail_reads, _, _ := tail_sets(f, ctx, block)
		for reg in tail_reads.registers() {
			if snapshot_value(&f.blocks[block].register_out, reg) < 0 && !written.contains(reg) {
				reads.insert(reg)
			}
		}
	}
	for exit in frame.exits {
		if !exit.tail_call { continue }
		tail_reads, _, _ := tail_sets(f, ctx, exit.block)
		reads = reads.union(exit.preserved.intersection(tail_reads))
	}
	reads.remove(ir.stack_register(f.abi))
	for reg in 0 .. ir.register_count { if ir.is_flag_register(reg) { reads.remove(reg) } }
	mut codes := u32(0)
	if !exits.has_indirect {
		for slot, mask in widths {
			codes |= width_code(mask, slot >= ir.argument_registers(f.abi).len) << (2 * slot)
		}
	}
	return reads, codes
}
