// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Argument preparation walks translated from interface/present.rs.
module analysis

import ir

fn all_registers() RegisterSet {
	mut set := RegisterSet{}
	for reg in 0 .. ir.register_count { set.insert(reg) }
	return set
}

fn effect_writes(f &ir.Function, inst ir.Inst, reg int) bool {
	if inst.op == .unknown { return reg in f.effects[int(inst.imm)].writes }
	if inst.op == .call { return reg in f.calls[int(inst.imm)].written_registers(f.abi) }
	return false
}

fn untouched_entries(f &ir.Function, cfg &ir.Cfg) []RegisterSet {
	mut out := []RegisterSet{len: f.blocks.len}
	out[f.entry] = all_registers()
	mut changed := true
	for changed {
		changed = false
		for block in cfg.order {
			mut set := out[block]
			for id in f.blocks[block].instructions {
				inst := f.insts[id]
				if inst.op == .call {
					for reg in f.calls[int(inst.imm)].written_registers(f.abi) { set.remove(reg) }
				} else if inst.op == .unknown {
					for reg in f.effects[int(inst.imm)].writes { set.remove(reg) }
				}
			}
			for successor in cfg.successors[block] {
				joined := out[successor].union(set)
				if joined != out[successor] {
					out[successor] = joined
					changed = true
				}
			}
		}
	}
	return out
}

fn unprepared(f &ir.Function, cfg &ir.Cfg, value int, reg int, untouched RegisterSet) bool {
	mut pending := [value]
	mut visited := []int{}
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 { return true }
		if id in visited { continue }
		if visited.len >= 64 { return false }
		visited << id
		i := f.insts[id]
		if i.op == .entry_reg && i.reg == reg && untouched.contains(reg) { return true }
		if projection_call(f, id) >= 0 && projection_register(f, id) == reg { return true }
		if i.op == .undef && i.undef_kind == .clobber && i.reg == reg { return true }
		if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << input.value }
			}
		}
	}
	return false
}

fn call_use_counts(f &ir.Function) []int {
	mut uses := []int{len: f.insts.len}
	for id, i in f.insts {
		if i.op in [.nop, .set_reg] { continue }
		for value in f.value_operands(id) { if value >= 0 { uses[value]++ } }
	}
	for block in f.blocks {
		if block.term.cond >= 0 { uses[block.term.cond]++ }
		if block.term.value >= 0 { uses[block.term.value]++ }
	}
	return uses
}

fn changes_between(f &ir.Function, block int, from int, until int, reg int) bool {
	mut started := from < 0
	for id in f.blocks[block].instructions {
		if id == until { break }
		if started && effect_writes(f, f.insts[id], reg) { return true }
		if id == from { started = true }
	}
	return false
}

fn set_again(f &ir.Function, cfg &ir.Cfg, value int, call int, block int, reg int) bool {
	defined := f.instruction_block(value)
	if defined < 0 { return false }
	if defined == block { return changes_between(f, block, value, call, reg) }
	if changes_between(f, block, -1, call, reg) { return true }
	mut pending := cfg.predecessors[block].clone()
	mut visited := []int{}
	for pending.len > 0 {
		at := pending.pop()
		if at in visited { continue }
		if visited.len >= 256 { return false }
		visited << at
		if at == defined {
			if !changes_between(f, at, value, -1, reg) { return false }
			continue
		}
		if changes_between(f, at, -1, -1, reg) { continue }
		if cfg.predecessors[at].len == 0 { return false }
		pending << cfg.predecessors[at]
	}
	return true
}

fn set_for_call(f &ir.Function, cfg &ir.Cfg, call int, block int, value int, reg int, untouched RegisterSet, uses &[]int) bool {
	if unprepared(f, cfg, value, reg, untouched) { return false }
	if _ := constant(f, value) { return set_again(f, cfg, value, call, block, reg) }
	id := resolved(f, value)
	return id >= 0 && f.instruction_block(id) == block && (*uses)[id] == 1 && f.insts[id].op != .phi
}

fn caller_sets(f &ir.Function, cfg &ir.Cfg, call int, block int, value int, reg int, untouched RegisterSet, uses &[]int) bool {
	if _ := constant(f, value) { return !unprepared(f, cfg, value, reg, untouched) }
	return set_for_call(f, cfg, call, block, value, reg, untouched, uses)
}

fn entry_copy(f &ir.Function, value int) int {
	mut id := resolved(f, value)
	for _ in 0 .. 8 {
		if id < 0 { return -1 }
		i := f.insts[id]
		if i.op == .entry_reg { return i.reg }
		if i.op !in [.copy, .zext, .sext, .trunc] { return -1 }
		id = resolved(f, i.a)
	}
	return -1
}

fn prepared_low_bits(f &ir.Function, value int) int {
	id := resolved(f, value)
	if id < 0 || f.insts[id].bits != 64 { return 0 }
	i := f.insts[id]
	if i.op == .insert && i.imm == 0 && f.insts[i.b].bits in [8, 16] { return f.insts[i.b].bits }
	if i.op == .bor {
		for index in 0 .. 2 {
			base := f.insts[i.operand(index)]
			part := i.operand(1 - index)
			if base.op != .band { continue }
			mut part_bits := 65
			if c := constant(f, part) {
				part_bits = 0
				for bit in 0 .. 64 { if c >> bit != 0 { part_bits = bit + 1 } }
			} else if f.insts[part].op == .zext {
				part_bits = f.insts[f.insts[part].a].bits
			}
			for operand in [base.a, base.b] {
				if mask := constant(f, operand) {
					for bits in [8, 16] {
						if mask == ~ir.width_mask(bits) && part_bits <= bits { return bits }
					}
				}
			}
		}
	}
	return 0
}

fn is_clobber(f &ir.Function, value int, reg int) bool {
	id := resolved(f, value)
	return id >= 0 && f.insts[id].op == .undef && f.insts[id].undef_kind == .clobber && f.insts[id].reg == reg
}

fn frame_address_value(frame &FrameInfo, value int) bool {
	return value >= 0 && value < frame.addresses.len && frame.addresses[value].kind == .frame
}

fn position_after(abi ir.Abi, later int, earlier int) bool {
	mut a := argument_slot(abi, later)
	mut b := argument_slot(abi, earlier)
	if a < 0 || b < 0 { return false }
	ints := ir.argument_registers(abi).len
	if abi == .win64 {
		a %= ints
		b %= ints
	} else if (a < ints) != (b < ints) {
		return false
	}
	return a > b
}

fn holds_call_operand(f &ir.Function, call int, block int, reg int) bool {
	value := resolved(f, call_snapshot(f, call, block, reg))
	if value < 0 { return false }
	if _ := constant(f, value) { return false }
	ints := ir.argument_registers(f.abi)
	if reg == ints[0] || reg == ir.vector_result_register(f.abi) { return false }
	mut target := f.blocks[block].term.value
	if call >= 0 { target = f.calls[int(f.insts[call].imm)].indirect }
	target = resolved(f, target)
	if target == value { return true }
	if target >= 0 && f.insts[target].op == .load {
		address := resolved(f, f.insts[target].a)
		base := if address >= 0 && f.insts[address].op == .add {
			resolved(f, f.insts[address].a)
		} else {
			address
		}
		if base == value && f.insts[value].op == .load { return true }
	}
	for other in ir.candidate_argument_registers(f.abi) {
		if position_after(f.abi, reg, other) && resolved(f, call_snapshot(f, call, block, other)) == value {
			return true
		}
	}
	return false
}

fn call_frame(frame &FrameInfo, call int, block int) ?CallFrame {
	if call >= 0 {
		for site in frame.calls { if site.inst == call { return site } }
	} else {
		for site in frame.tail_calls { if site.block == block { return site } }
	}
	return none
}

fn removable_argument_store(frame &FrameInfo, offset i64) bool {
	index := frame.slot_at(offset)
	return index >= 0 && frame.slots[index].loads == 0
}

fn argument_only(frame &FrameInfo, offset i64) bool {
	index := frame.slot_at(offset)
	return index >= 0 && frame.slots[index].loads == 0 && frame.slots[index].area == .local && frame.slots[index].reason !in [
		.escaped,
		.aligned,
	]
}

fn stack_argument(frame &FrameInfo, call int, block int, off i64, name &string, abi ir.Abi) Argument {
	return stack_argument_width(frame, call, block, off, name, abi, 0)
}

fn asserted_stack_argument(frame &FrameInfo, call int, block int, param &ProtoParam, abi ir.Abi) Argument {
	mut out := stack_argument_width(frame, call, block, param.loc.offset, &param.name, abi, param.bits)
	out.bits = param.bits
	// Legacy x86 matching permits eight-byte ABI slots. An asserted subword
	// parameter needs an exact byte range, including when no exact store exists.
	out.value = -1
	out.store = -1
	out.store_removable = false
	if out.slot_size < param.bits / 8 { out.has_slot = false }
	if out.has_slot { out.slot_size = param.bits / 8 }
	cf := call_frame(frame, call, block) or { return out }
	if !cf.sp_known && !cf.relative { return out }
	position := (if cf.relative { i64(0) } else { cf.sp }) + param.loc.offset - ir.return_address_size(abi)
	if !cf.relative {
		index := frame.slot_at(position)
		if index >= 0 && position + param.bits / 8 <= frame.slots[index].offset + frame.slots[index].size {
			out.has_slot = true
			out.slot_offset = position
			out.slot_size = param.bits / 8
		}
	}
	for index in cf.args_start .. cf.args_start + cf.args_len {
		arg := frame.stack_args[index]
		if arg.offset == position && param.bits <= arg.size * 8 {
			out.value = arg.value
			out.store = arg.store
			out.store_removable = call < 0 || (!cf.relative && removable_argument_store(frame, arg.offset))
			return out
		}
	}
	if call < 0 {
		for input in frame.inputs {
			if input.offset == position && param.bits <= input.size * 8 && input.load >= 0 {
				out.value = input.load
				return out
			}
		}
	}
	return out
}

fn stack_argument_width(frame &FrameInfo, call int, block int, off i64, name &string, abi ir.Abi, bits int) Argument {
	mut out := Argument{
		loc:  Location{ kind: .stack, offset: off }
		name: name.clone()
		bits: if abi.is_arm64() {
			bits
		} else {
			0
		}
	}
	cf := call_frame(frame, call, block) or { return out }
	if !cf.sp_known && !cf.relative { return out }
	position := (if cf.relative { i64(0) } else { cf.sp }) + off - ir.return_address_size(abi)
	for index in cf.args_start .. cf.args_start + cf.args_len {
		arg := frame.stack_args[index]
		if arg.offset == position && (!abi.is_arm64() || bits <= arg.size * 8) {
			out.value = arg.value
			out.store = arg.store
			if abi.is_arm64() && out.bits == 0 { out.bits = arg.size * 8 }
			out.store_removable = call < 0 || (!cf.relative && removable_argument_store(frame, arg.offset))
			return out
		}
	}
	if call < 0 {
		for input in frame.inputs {
			if input.offset == position && (if abi.is_arm64() {
				bits <= input.size * 8
			} else {
				input.size == 8
			}) && input.load >= 0 {
				out.value = input.load
				if abi.is_arm64() && out.bits == 0 { out.bits = input.size * 8 }
				return out
			}
		}
	}
	word := (off - ir.stack_argument_offset(abi)) / 8
	if !cf.relative && (call < 0 || (word >= 0 && word < 32 && cf.written & (u32(1) << word) != 0)) {
		if abi.is_arm64() && call >= 0 {
			slot := frame.slot_at(position)
			if slot < 0 || (bits > 0 && position + (bits + 7) / 8 > frame.slots[slot].offset + frame.slots[slot].size) {
				return out
			}
		}
		out.has_slot = true
		out.slot_offset = position
		out.slot_size = if abi.is_arm64() && bits > 0 { (bits + 7) / 8 } else { 8 }
		for slot in frame.slots {
			if slot.base == 0 && slot.offset == position && slot.size < out.slot_size {
				out.slot_size = slot.size
				break
			}
		}
	}
	return out
}
