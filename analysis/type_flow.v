// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Whole-program class-flow facts translated from types/flow.rs. These describe
// value and memory-cell flow; they do not rewrite the machine semantics.
module analysis

import ir

fn type_slots_of(params &[10]int, value int) u16 {
	if value < 0 { return 0 }
	mut bits := u16(0)
	for index in 0 .. 10 { if params[index] == value { bits |= u16(1) << index } }
	return bits
}

fn type_flow_cells(f &ir.Function, cfg &ir.Cfg, mut work TypeWork, mut out TypeFacts, mut covered []bool, mut params [10]int) {
	for id, inst in f.insts {
		if inst.op !in [.load, .store] { continue }
		write := inst.op == .store
		value := if write { inst.b } else { id }
		if f.insts[value].bits != 64 { continue }
		if write {
			if c := constant(f, value) {
				if c == 0 { continue }
			}
		}
		mut kind := FlowKind.unknown
		mut offset := i64(0)
		mut global := u64(0)
		if address := constant(f, inst.a) {
			global = address
			kind = if write { .global_store } else { .global_load }
		} else {
			address := type_constant_offset(f, inst.a) or { continue }
			if !type_is_frame(f, address.base) || address.offset < -2147483648 || address.offset > 2147483647 {
				continue
			}
			offset = address.offset
			if write {
				if offset >= 0 { continue }
				kind = .frame_store
			} else {
				reach := type_reaching_store(f, cfg, id, offset)
				if reach.kind == .store {
					covered[id] = true
					local := type_candidate(f, mut work, id)
					if local < 0 { continue }
					from := type_candidate(f, mut work, reach.value)
					if from >= 0 {
						if from != local {
							out.flow << FlowFact{ value: local, kind: .copy, object: from }
						}
					} else {
						c := constant(f, reach.value) or { u64(1) }
						if c != 0 {
							out.flow << FlowFact{ value: local, kind: .unknown, reason: unknown_load }
						}
					}
					continue
				}
				if reach.kind == .entry && offset >= 0 {
					slot := type_flow_stack_slot(f.abi, offset)
					local := type_candidate(f, mut work, id)
					if slot >= 0 && local >= 0 {
						out.flow << FlowFact{ value: local, kind: .parameter, slot: slot }
						covered[id] = true
						params[slot] = local
					}
					continue
				}
				if offset >= 0 { continue }
				kind = .frame_load
			}
		}
		local := type_candidate(f, mut work, value)
		if local >= 0 {
			out.flow << FlowFact{ value: local, kind: kind, offset: offset, address: global }
			if !write { covered[id] = true }
		} else if write {
			if kind == .global_store {
				if c := constant(f, value) {
					out.flow << FlowFact{ value: id, kind: .global_store_constant, address: global, constant: c }
					continue
				}
			}
			out.flow << FlowFact{
				value:   id
				kind:    if kind == .global_store {
					.global_store_other
				} else {
					.frame_store_other
				}
				offset:  offset
				address: global
			}
		}
	}
}

fn type_flow_calls(f &ir.Function, ctx &TypeContext, iface &FunctionInterface, mut work TypeWork, mut out TypeFacts, mut covered []bool, params &[10]int, mut shape TypeShape) {
	for call in iface.calls {
		result := type_call_def(f, call.call, call.results[0])
		if call.target == 0 {
			target := if call.tail {
				f.blocks[call.block].term.value
			} else {
				f.calls[int(f.insts[call.call].imm)].indirect
			}
			if target >= 0 && f.insts[target].op == .load && result >= 0 {
				if global := constant(f, f.insts[target].a) {
					local := type_candidate(f, mut work, result)
					if local >= 0 {
						out.flow << FlowFact{ value: local, kind: .code_result, address: global }
						covered[result] = true
					}
				}
			}
			continue
		}
		if call.callee == .prototype || (!call.tail && ctx.allocators[call.target]) {
			if result >= 0 {
				covered[result] = true
				local := type_candidate(f, mut work, result)
				if local >= 0 { out.flow << FlowFact{ value: local, kind: .fresh } }
			}
			continue
		}
		if call.tail {
			if iface.result.shape.kind == .value {
				out.flow << FlowFact{ value: -1 - call.block, kind: .forward, callee: call.target }
			}
		} else if result >= 0 {
			local := type_candidate(f, mut work, result)
			if local >= 0 {
				out.flow << FlowFact{ value: local, kind: .result, callee: call.target }
				covered[result] = true
			}
		}
		for index in call.args_start .. call.args_start + call.args_len {
			arg := &iface.args[index]
			if arg.value < 0 { continue }
			slot := type_flow_slot(f.abi, arg.loc)
			if slot < 0 { continue }
			kind, points, writes := type_callee_param(&work, call, slot)
			if kind in [.int_, .float_] { continue }
			if points {
				address := type_constant_offset(f, arg.value) or { TypeOffset{ base: arg.value } }
				if address.base >= 0 && f.insts[address.base].bits == 64 && !type_const(f, address.base) {
					bits := type_slots_of(params, work.root(address.base))
					shape.points |= bits
					if writes { shape.writes |= bits }
				}
			}
			type_arg_fact(f, ctx, mut work, mut out, if call.tail {
				-1 - call.block
			} else {
				call.call
			}, call.target, slot, arg.value, points, writes)
		}
	}
	for virtual in out.virtual_calls {
		object := type_candidate(f, mut work, virtual.object)
		if object < 0 || virtual.offset < -2147483648 || virtual.offset > 2147483647 { continue }
		mut index := -1
		for at, call in iface.calls {
			if call.call == virtual.call && call.block == virtual.block {
				index = at
				break
			}
		}
		if index < 0 { continue }
		call := iface.calls[index]
		result := type_call_def(f, call.call, call.results[0])
		if result >= 0 {
			local := type_candidate(f, mut work, result)
			if local >= 0 {
				out.flow << FlowFact{ value: local, kind: .virtual_result, object: object, offset: virtual.offset, slot: int(virtual.slot) }
				covered[result] = true
			}
		}
		for arg_index in call.args_start .. call.args_start + call.args_len {
			arg := &iface.args[arg_index]
			if arg.value < 0 { continue }
			slot := type_flow_slot(f.abi, arg.loc)
			if slot < 1 { continue }
			local := type_candidate(f, mut work, arg.value)
			if local < 0 {
				if c := constant(f, arg.value) {
					if c == 0 { continue }
				}
			}
			out.flow << FlowFact{
				value:    if local >= 0 {
					local
				} else {
					if call.tail { -1 - call.block } else { call.call }
				}
				kind:     if local >= 0 { .virtual_argument } else { .virtual_argument_other }
				object:   object
				offset:   virtual.offset
				slot:     int(virtual.slot)
				argument: slot
			}
		}
	}
}

fn type_flow_fields(f &ir.Function, ctx &TypeContext, mut work TypeWork, mut out TypeFacts, mut covered []bool, params &[10]int, mut shape TypeShape) {
	mut vtables := []ClassedValue{}
	for access in work.accesses {
		if access.stride != 0 || access.bits != 64 || access.offset < 0 || access.offset >= type_max_offset || type_candidate(f, mut work, access.root) < 0 {
			continue
		}
		if access.write && access.offset == 0 {
			if c := constant(f, access.value) {
				if c in ctx.vtable_classes {
					vtables << ClassedValue{ value: access.base, class_id: ctx.vtable_classes[c] }
					continue
				}
			}
		}
		shape.points |= type_slots_of(params, access.root)
		if access.write { shape.writes |= type_slots_of(params, access.root) }
		local := type_candidate(f, mut work, access.value)
		if local >= 0 {
			out.flow << FlowFact{ value: local, kind: if access.write { .store } else { .load }, object: access.root, offset: access.offset }
			if !access.write { covered[access.value] = true }
		} else if access.write {
			c := constant(f, access.value) or { u64(1) }
			if c != 0 {
				out.flow << FlowFact{ value: access.value, kind: .store_other, object: access.root, offset: access.offset }
			}
		}
	}
	vtables.sort_with_compare(type_classed_compare)
	mut index := 0
	for index < vtables.len {
		object := vtables[index].value
		mut best := vtables[index].class_id
		mut next := index + 1
		for next < vtables.len && vtables[next].value == object {
			class_id := vtables[next].class_id
			if best >= 0 {
				if type_derives(ctx, class_id, best) {
					best = class_id
				} else if !type_derives(ctx, best, class_id) {
					best = -1
				}
			}
			next++
		}
		if best >= 0 {
			local := type_candidate(f, mut work, object)
			if local >= 0 { out.flow << FlowFact{ value: local, kind: .built, class_id: best } }
		}
		index = next
	}
}

fn type_flow_unknown(f &ir.Function, mut work TypeWork, mut out TypeFacts, mut covered []bool) {
	for item in work.casts { if item.value >= 0 { covered[item.value] = true } }
	for id, inst in f.insts {
		if covered[id] || inst.op == .nop { continue }
		mut why := -1
		call := projection_call(f, id)
		if inst.op == .load {
			why = unknown_load
			if address := type_constant_offset(f, inst.a) {
				if type_is_frame(f, address.base) {
					why = unknown_caller_frame
				} else if f.insts[address.base].op in [.add, .sub, .shl, .mul] {
					why = unknown_element
				}
			}
		} else if call >= 0 {
			why = if f.calls[int(f.insts[call].imm)].target == 0 {
				unknown_indirect
			} else {
				unknown_call
			}
		} else if inst.op == .entry_reg && inst.reg != ir.stack_register(f.abi) {
			why = unknown_entry
		}
		if why >= 0 {
			local := type_candidate(f, mut work, id)
			if local >= 0 { out.flow << FlowFact{ value: local, kind: .unknown, reason: why } }
		}
	}
}

fn type_flow_locals(f &ir.Function, mut work TypeWork, mut out TypeFacts) {
	mut ids := []int{}
	for fact in out.flow {
		if !fact.without_local() && fact.value >= 0 && fact.value !in ids { ids << fact.value }
		object := type_fact_object(fact)
		if object >= 0 && object !in ids { ids << object }
	}
	this_root := work.root(work.this_value)
	if this_root >= 0 && this_root !in ids { ids << this_root }
	ids.sort()
	mut positions := []int{len: f.insts.len, init: -1}
	for root in ids {
		mut local := FlowLocal{ value: root, this_: this_root == root, printed: work.views[root] >= 0 }
		for classed in work.classed {
			if classed.root == root {
				local.class_id = classed.class_id
				break
			}
		}
		for access in work.accesses {
			if access.root == root && access.stride == 0 && access.offset >= 0 && access.offset < type_max_offset {
				end := u32(access.offset + access.bits / 8)
				if end > local.extent { local.extent = end }
			}
		}
		positions[root] = out.flow_locals.len
		out.flow_locals << local
	}
	for virtual in out.virtual_calls {
		root := work.root(virtual.object)
		pos := positions[root]
		if pos < 0 { continue }
		out.flow_locals[pos].printed = true
		out.flow_locals[pos].virtual_calls++
		if virtual.offset == 0 && virtual.slot + 1 > out.flow_locals[pos].slots {
			out.flow_locals[pos].slots = virtual.slot + 1
		}
	}
	mut sourced := []bool{len: out.flow_locals.len}
	for index, local in out.flow_locals { sourced[index] = local.this_ || local.class_id >= 0 }
	for fact in out.flow {
		if fact.value < 0 || fact.value >= positions.len { continue }
		pos := positions[fact.value]
		if pos < 0 { continue }
		if fact.kind in [.parameter, .return_] {
			out.flow_locals[pos].printed = true
			out.flow_locals[pos].signature = true
		}
		if fact.is_source() { sourced[pos] = true }
	}
	mut rewritten := []FlowFact{}
	for fact in out.flow {
		object := type_fact_object(fact)
		object_sourced := object >= 0 && positions[object] >= 0 && sourced[positions[object]]
		if fact.kind in [.load, .copy] && !object_sourced {
			rewritten << FlowFact{
				value:  fact.value
				kind:   .unknown
				reason: if fact.kind == .load {
					unknown_field
				} else {
					unknown_load
				}
			}
			continue
		}
		if object >= 0 && !object_sourced { continue }
		if fact.value >= 0 && fact.value < positions.len && positions[fact.value] >= 0 && !sourced[positions[fact.value]] {
			if fact.kind == .argument {
				rewritten << FlowFact{ value: fact.value, kind: .argument_other, callee: fact.callee, slot: fact.slot }
				continue
			}
			if fact.kind == .return_ {
				rewritten << FlowFact{ value: fact.value, kind: .return_other }
				continue
			}
		}
		rewritten << fact
	}
	out.flow = rewritten
	mut needed := []bool{len: out.flow_locals.len}
	for index, local in out.flow_locals {
		needed[index] = sourced[index] && local.printed && !local.this_
	}
	for fact in out.flow {
		if fact.is_sink() && fact.value >= 0 && fact.value < positions.len {
			pos := positions[fact.value]
			if pos >= 0 { needed[pos] = true }
		}
		object := type_fact_object(fact)
		if object >= 0 {
			pos := positions[object]
			if pos >= 0 { needed[pos] = true }
		}
	}
	mut kept_facts := []FlowFact{}
	for fact in out.flow {
		if fact.without_local() || (fact.value >= 0 && fact.value < positions.len && positions[fact.value] >= 0 && needed[positions[fact.value]]) {
			if kept_facts.len == 0 || kept_facts.last() != fact { kept_facts << fact }
		}
	}
	out.flow = kept_facts
	mut locals := []FlowLocal{}
	for index, local in out.flow_locals { if needed[index] { locals << local } }
	out.flow_locals = locals
}

fn type_record_flow(f &ir.Function, ctx &TypeContext, iface &FunctionInterface, mut work TypeWork, mut out TypeFacts, mut shape TypeShape) {
	mut covered := []bool{len: f.insts.len}
	type_frame_objects(f, ctx, iface, mut work, mut out, mut covered)
	mut params := [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1]!
	for slot, reg in ir.argument_registers(f.abi) {
		if slot >= 8 { break }
		value := type_entry(&work, reg)
		local := type_candidate(f, mut work, value)
		if local >= 0 {
			out.flow << FlowFact{ value: local, kind: .parameter, slot: slot }
			covered[value] = true
			params[slot] = local
		}
	}
	cfg := ir.control_flow(f)
	type_flow_cells(f, &cfg, mut work, mut out, mut covered, mut params)
	shape.points = 0
	shape.writes = 0
	type_flow_calls(f, ctx, iface, mut work, mut out, mut covered, &params, mut shape)
	type_flow_fields(f, ctx, mut work, mut out, mut covered, &params, mut shape)
	for value in work.returned {
		local := type_candidate(f, mut work, value)
		out.flow << FlowFact{
			value: if local >= 0 { local } else { value }
			kind:  if local >= 0 {
				.return_
			} else {
				.return_other
			}
		}
	}
	type_flow_unknown(f, mut work, mut out, mut covered)
	type_flow_sort(mut out.flow)
	type_prune_frame(mut out)
	type_flow_locals(f, mut work, mut out)
}
