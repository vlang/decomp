// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Receiver and exact-vtable recognition translated from types/vcalls.rs.
module analysis

import ir

struct TypeOffset {
	base   int
	offset i64
}

fn type_constant_offset(f &ir.Function, value int) ?TypeOffset {
	mut current := resolved(f, value)
	mut offset := i64(0)
	for _ in 0 .. 8 {
		if current < 0 { return none }
		i := f.insts[current]
		if i.op == .add {
			if c := constant(f, i.b) {
				offset += i64(c)
				current = resolved(f, i.a)
			} else if c := constant(f, i.a) {
				offset += i64(c)
				current = resolved(f, i.b)
			} else {
				break
			}
		} else if i.op == .sub {
			if c := constant(f, i.b) {
				offset -= i64(c)
				current = resolved(f, i.a)
			} else {
				break
			}
		} else {
			break
		}
	}
	if type_const(f, current) { return none }
	return TypeOffset{ base: current, offset: offset }
}

struct TypeSlotLoad {
	vptr int
	slot u32
}

fn type_slot_load(f &ir.Function, target int) ?TypeSlotLoad {
	id := resolved(f, target)
	if id < 0 || f.insts[id].op != .load || f.insts[id].bits != 64 { return none }
	address := type_constant_offset(f, f.insts[id].a) or { return none }
	if f.insts[address.base].op != .load || f.insts[address.base].bits != 64 || address.offset < 0 || address.offset % 8 != 0 || address.offset / 8 >= 1 << 14 {
		return none
	}
	return TypeSlotLoad{ vptr: address.base, slot: u32(address.offset / 8) }
}

fn type_stack_pointer(f &ir.Function, value int) bool {
	address := type_constant_offset(f, value) or { return false }
	return f.insts[address.base].op == .entry_reg && f.insts[address.base].reg == ir.stack_register(f.abi)
}

fn type_stored_vptr(f &ir.Function, vptr int, object int, offset i64) u64 {
	block := f.instruction_block(vptr)
	if block < 0 { return 0 }
	object_in_frame := type_stack_pointer(f, object)
	mut cursor := -1
	for index, id in f.blocks[block].instructions {
		if id == vptr {
			cursor = index - 1
			break
		}
	}
	for cursor >= 0 {
		id := f.blocks[block].instructions[cursor]
		cursor--
		i := f.insts[id]
		if i.op in [.call, .unknown] { return 0 }
		if i.op != .store { continue }
		bytes := i64(i.bits / 8)
		if address := type_constant_offset(f, i.a) {
			if address.base == object {
				if address.offset == offset && bytes == 8 { return constant(f, i.b) or { 0 } }
				if address.offset <= offset - bytes || address.offset >= offset + 8 { continue }
				return 0
			}
		}
		if !object_in_frame && type_stack_pointer(f, i.a) { continue }
		return 0
	}
	return 0
}

fn type_virtual_calls(f &ir.Function, iface &FunctionInterface, mut work TypeWork, mut out TypeFacts) {
	first := ir.argument_registers(f.abi)[0]
	for call in iface.calls {
		target := if call.tail {
			f.blocks[call.block].term.value
		} else {
			f.calls[int(f.insts[call.call].imm)].indirect
		}
		load := type_slot_load(f, target) or { continue }
		receiver := resolved(f, call_snapshot(f, call.call, call.block, first))
		if receiver < 0 { continue }
		address := type_constant_offset(f, f.insts[load.vptr].a) or { continue }
		mut passed := receiver == address.base || receiver == f.insts[load.vptr].a
		if !passed {
			if offset := type_constant_offset(f, receiver) { passed = offset.base == address.base }
		}
		if !passed { continue }
		exact := type_stored_vptr(f, load.vptr, address.base, address.offset)
		out.virtual_calls << VirtualCall{ call: call.call, block: call.block, address: call.address, receiver: receiver, object: address.base, offset: address.offset, slot: load.slot, exact: exact }
		root := work.root(load.vptr)
		if root !in work.vptr_roots { work.vptr_roots << root }
	}
	work.vptr_roots.sort()
}

fn type_value_origin(f &ir.Function, mut work TypeWork, object int) ValueOrigin {
	i := f.insts[object]
	if i.op == .entry_reg { return .parameter }
	if i.op == .phi { return .merge }
	call := projection_call(f, object)
	if call >= 0 {
		site := &f.calls[int(f.insts[call].imm)]
		if site.target != 0 { return .direct_result }
		if _ := type_slot_load(f, site.indirect) { return .virtual_result }
		return .indirect_result
	}
	if i.op == .load {
		address := type_constant_offset(f, i.a) or { return .global }
		if work.flags_of(address.base) & ty_frame != 0 { return .stack }
		root := work.root(address.base)
		if f.insts[address.base].op in [.add, .sub, .shl, .mul] { return .element }
		return if work.views[root] >= 0 { .field_of_typed } else { .field }
	}
	return .other
}

fn type_virtual_classes(f &ir.Function, mut work TypeWork, mut out TypeFacts) {
	for index in 0 .. out.virtual_calls.len {
		object := out.virtual_calls[index].object
		root := work.root(object)
		view := work.views[root]
		if view >= 0 { out.virtual_calls[index].class_id = tag_class(out.views[view].tag) }
		if out.virtual_calls[index].class_id < 0 {
			origin := type_value_origin(f, mut work, object)
			out.stats.untyped_receivers[int(origin)]++
		} else {
			out.stats.virtual_calls_class++
		}
		if out.virtual_calls[index].exact != 0 { out.stats.virtual_calls_exact++ }
	}
	out.stats.virtual_calls = out.virtual_calls.len
	for view in out.views { if tag_class(view.tag) >= 0 { out.stats.class_views++ } }
	if work.this_value >= 0 {
		root := work.root(work.this_value)
		view := work.views[root]
		if view >= 0 && tag_class(out.views[view].tag) == work.this_class {
			out.stats.this_typed = 1
			out.this_reg = work.this_reg
		}
	}
}
