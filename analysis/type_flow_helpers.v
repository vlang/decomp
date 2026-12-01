// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Frame cells, reaching stores and object candidates from types/flow.rs.
module analysis

import ir

pub const flow_slots = 10
pub const flow_stack_slots = 2
pub const unknown_element = 0
pub const unknown_caller_frame = 1
pub const unknown_load = 2
pub const unknown_field = 3
pub const unknown_indirect = 4
pub const unknown_call = 5
pub const unknown_entry = 6

fn type_is_frame(f &ir.Function, value int) bool {
	return value >= 0 && value < f.insts.len && f.insts[value].op == .entry_reg && f.insts[value].reg == ir.stack_register(f.abi)
}

fn type_frame_object(f &ir.Function, work &TypeWork, value int) int {
	address := type_constant_offset(f, value) or { return -1 }
	if !type_is_frame(f, address.base) { return -1 }
	for object in work.frame_objects {
		if object.offset == address.offset { return object.class_id }
	}
	return -1
}

fn type_candidate(f &ir.Function, mut work TypeWork, value int) int {
	if type_const(f, value) || f.insts[value].bits != 64 { return -1 }
	root := work.root(value)
	flags := work.flags[root]
	if flags & ty_frame != 0 {
		return if type_frame_object(f, &work, value) >= 0 { root } else { -1 }
	}
	vt, _ := type_decide(flags, 64)
	return if vt.kind in [.int_, .float_] { -1 } else { root }
}

fn type_flow_stack_slot(abi ir.Abi, offset i64) int {
	at := offset - ir.stack_argument_offset(abi)
	return if at >= 0 && at % 8 == 0 && at / 8 < flow_stack_slots {
		(if abi.is_arm64() { 8 } else { 6 }) + int(at / 8)
	} else {
		-1
	}
}

fn type_flow_slot(abi ir.Abi, loc Location) int {
	if loc.kind == .stack { return type_flow_stack_slot(abi, loc.offset) }
	slot := argument_slot(abi, loc.reg)
	return if slot >= 0 && slot < ir.argument_registers(abi).len && slot < 8 { slot } else { -1 }
}

struct TypeFrameRange {
	start i64
	end   i64
}

fn type_frame_objects(f &ir.Function, ctx &TypeContext, iface &FunctionInterface, mut work TypeWork, mut out TypeFacts, mut covered []bool) {
	mut other_stores := []TypeFrameRange{}
	for inst in f.insts {
		if inst.op != .store { continue }
		address := type_constant_offset(f, inst.a) or { continue }
		if !type_is_frame(f, address.base) || address.offset >= 0 { continue }
		if value := constant(f, inst.b) {
			if inst.bits == 64 && value in ctx.vtable_classes {
				work.frame_objects << FrameObject{ offset: address.offset, class_id: ctx.vtable_classes[value] }
				continue
			}
			if inst.bits == 64 && ctx.image_addresses[value] { continue }
		}
		other_stores << TypeFrameRange{ start: address.offset, end: address.offset + inst.bits / 8 }
	}
	for call in iface.calls {
		if call.target !in ctx.constructors { continue }
		for index in call.args_start .. call.args_start + call.args_len {
			arg := &iface.args[index]
			if arg.loc.kind != .register || argument_slot(f.abi, arg.loc.reg) != 0 { continue }
			address := type_constant_offset(f, arg.value) or { continue }
			if type_is_frame(f, address.base) && address.offset < 0 {
				work.frame_objects << FrameObject{ offset: address.offset, class_id: ctx.constructors[call.target] }
			}
		}
	}
	work.frame_objects.sort_with_compare(type_frame_object_compare)
	mut compact := []FrameObject{}
	mut index := 0
	for index < work.frame_objects.len {
		item := work.frame_objects[index]
		mut best := item.class_id
		for range in other_stores {
			if range.start < item.offset + 8 && range.end > item.offset { best = -1 }
		}
		mut next := index + 1
		for next < work.frame_objects.len && work.frame_objects[next].offset == item.offset {
			class_id := work.frame_objects[next].class_id
			if best >= 0 {
				if type_derives(ctx, class_id, best) {
					best = class_id
				} else if !type_derives(ctx, best, class_id) {
					best = -1
				}
			}
			next++
		}
		if best >= 0 { compact << FrameObject{ offset: item.offset, class_id: best } }
		index = next
	}
	work.frame_objects = compact
	for id, inst in f.insts {
		if inst.bits == 64 && inst.op in [.add, .sub] {
			class_id := type_frame_object(f, &work, id)
			local := type_candidate(f, mut work, id)
			if class_id >= 0 && local >= 0 {
				out.flow << FlowFact{ value: local, kind: .built, class_id: class_id }
				covered[id] = true
			}
		}
	}
}

enum TypeReachKind {
	unknown
	entry
	store
}

struct TypeReach {
	kind  TypeReachKind
	value int = -1
}

fn type_frame_reaches(f &ir.Function, value int, lowest i64, slot i64) bool {
	address := type_constant_offset(f, value) or { return false }
	return type_is_frame(f, address.base) && address.offset >= lowest && address.offset <= slot
}

fn type_reaching_store(f &ir.Function, cfg &ir.Cfg, load int, offset i64) TypeReach {
	mut block := f.instruction_block(load)
	if block < 0 { return TypeReach{} }
	lowest := if offset >= 0 { i64(0) } else { offset - 255 }
	mut cursor := -1
	for index, id in f.blocks[block].instructions {
		if id == load {
			cursor = index - 1
			break
		}
	}
	mut steps := 0
	for _ in 0 .. 16 {
		for cursor >= 0 {
			id := f.blocks[block].instructions[cursor]
			cursor--
			steps++
			if steps > 512 { return TypeReach{} }
			i := f.insts[id]
			if i.op == .unknown { return TypeReach{} }
			if i.op == .store {
				if type_frame_reaches(f, i.b, lowest, offset) { return TypeReach{} }
				address := type_constant_offset(f, i.a) or { continue }
				if !type_is_frame(f, address.base) { continue }
				if address.offset == offset && i.bits == 64 {
					return TypeReach{ kind: .store, value: i.b }
				}
				if address.offset < offset + 8 && address.offset + i.bits / 8 > offset {
					return TypeReach{}
				}
			} else if i.op == .call {
				site := &f.calls[int(i.imm)]
				for index, value in site.args {
					if index < site.arg_regs.len && site.arg_regs[index] == ir.stack_register(f.abi) {
						continue
					}
					if type_frame_reaches(f, value, lowest, offset) { return TypeReach{} }
				}
			}
		}
		if block == f.entry { return TypeReach{ kind: .entry } }
		if cfg.predecessors[block].len != 1 { return TypeReach{} }
		block = cfg.predecessors[block][0]
		cursor = f.blocks[block].instructions.len - 1
	}
	return TypeReach{}
}

fn type_callee_param(work &TypeWork, call CallArguments, slot int) (TypeKind, bool, bool) {
	for item in work.call_shapes {
		if item.call == call.call && item.block == call.block {
			bit := u16(1) << if slot > 9 { 9 } else { slot }
			return if slot < 8 { item.shape.kind(slot) } else { TypeKind.unknown }, item.shape.points & bit != 0, item.shape.writes & bit != 0
		}
	}
	return .unknown, true, true
}

fn type_arg_fact(f &ir.Function, ctx &TypeContext, mut work TypeWork, mut out TypeFacts, call int, target u64, slot int, value int, points bool, writes bool) {
	if address := constant(f, value) {
		if address == 0 { return }
		if points && ctx.image_addresses[address] && f.insts[value].bits == 64 {
			out.flow << FlowFact{ value: call, kind: .argument_global, callee: target, slot: slot, address: address }
		}
		out.flow << FlowFact{ value: call, kind: .argument_other, callee: target, slot: slot }
		return
	}
	if address := type_constant_offset(f, value) {
		if address.offset != 0 {
			if type_is_frame(f, address.base) {
				if points && address.offset < 0 && address.offset >= -2147483648 {
					out.flow << FlowFact{ value: call, kind: .argument_frame, callee: target, slot: slot, offset: address.offset, writes: writes }
				}
				local := type_candidate(f, mut work, value)
				out.flow << FlowFact{
					value:  if local >= 0 { local } else { call }
					kind:   if local >= 0 {
						.argument
					} else {
						.argument_other
					}
					callee: target
					slot:   slot
				}
				return
			}
			if address.offset > 0 && address.offset < type_max_offset {
				local := type_candidate(f, mut work, address.base)
				if local >= 0 {
					if points {
						out.flow << FlowFact{ value: local, kind: .argument_field, callee: target, slot: slot, offset: address.offset }
					}
					out.flow << FlowFact{ value: call, kind: .argument_other, callee: target, slot: slot }
					return
				}
			}
		}
	}
	local := if type_is_frame(f, value) { -1 } else { type_candidate(f, mut work, value) }
	out.flow << FlowFact{
		value:  if local >= 0 { local } else { call }
		kind:   if local >= 0 {
			.argument
		} else {
			.argument_other
		}
		callee: target
		slot:   slot
	}
	if local >= 0 && slot == 0 && target in ctx.constructors {
		out.flow << FlowFact{ value: local, kind: .built, class_id: ctx.constructors[target] }
	}
}

fn type_fact_object(fact FlowFact) int {
	return if fact.kind in [.load, .store, .store_other, .virtual_result, .virtual_argument,
		.virtual_argument_other, .copy] {
		fact.object
	} else {
		-1
	}
}

fn type_flow_sort(mut facts []FlowFact) {
	facts.sort_with_compare(type_fact_compare)
}

fn type_flow_any(values &[]i64, start i64, end i64) bool {
	for value in *values { if value >= start && value < end { return true } }
	return false
}

fn type_prune_frame(mut out TypeFacts) {
	mut loads := []i64{}
	mut stores := []i64{}
	mut passed := []i64{}
	mut written := []i64{}
	for fact in out.flow {
		if fact.kind == .frame_load { loads << fact.offset }
		if fact.kind in [.frame_store, .frame_store_other] { stores << fact.offset }
		if fact.kind == .argument_frame {
			passed << fact.offset
			if fact.writes { written << fact.offset }
		}
	}
	mut keep := []FlowFact{}
	for fact in out.flow {
		mut retain := true
		if fact.kind == .frame_load {
			retain = fact.offset in stores || type_flow_any(&written, fact.offset - 255, fact.offset + 1)
		} else if fact.kind in [.frame_store, .frame_store_other] {
			retain = fact.offset in loads || type_flow_any(&passed, fact.offset - 255, fact.offset + 1)
		} else if fact.kind == .argument_frame {
			mut others := 0
			for offset in passed { if offset == fact.offset { others++ } }
			retain = if fact.writes {
				type_flow_any(&loads, fact.offset, fact.offset + 256) || others > 1
			} else {
				type_flow_any(&stores, fact.offset, fact.offset + 256) || type_flow_any(&written, fact.offset, fact.offset + 256)
			}
		}
		if retain && (keep.len == 0 || keep.last() != fact) { keep << fact }
	}
	out.flow = keep
}
