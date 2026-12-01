// SPDX-License-Identifier: MIT
// Source-shaped cases from fd-analysis/tests/types.rs and classes.rs.
module analysis

import ir

fn types_function(name string) ir.Function {
	mut f := ir.new_function(name, 0x1000, .sysv)
	f.add_block(0x1000)
	return f
}

fn types_const(mut f ir.Function, block int, value u64, bits int) int {
	return f.append(block, ir.Inst{ op: .constant, imm: value, bits: bits })
}

fn types_offset(mut f ir.Function, block int, base int, offset i64) int {
	c := types_const(mut f, block, u64(offset), 64)
	return f.append(block, ir.Inst{ op: .add, a: base, b: c })
}

fn types_read(mut f ir.Function, reg int) int {
	return f.append(0, ir.Inst{ op: .get_reg, reg: reg })
}

fn types_entry_value(f &ir.Function, reg int) int {
	for id, inst in f.insts { if inst.op == .entry_reg && inst.reg == reg { return id } }
	return -1
}

fn types_return(mut f ir.Function, block int, value int) {
	sp := f.append(block, ir.Inst{ op: .get_reg, reg: 4 })
	end := types_offset(mut f, block, sp, 8)
	f.append(block, ir.Inst{ op: .set_reg, reg: 4, a: end })
	if value >= 0 { f.append(block, ir.Inst{ op: .set_reg, reg: 0, a: value }) }
	f.set_term(block, ir.Term{ kind: .ret, value: value })
}

fn types_run(mut f ir.Function, ctx &TypeContext, calls &InterfaceContext) TypeFacts {
	ir.optimize(mut f) or { panic(err) }
	mut frame := analyze_stack(mut f, &StackContext{}) or { panic(err) }
	ir.optimize(mut f) or { panic(err) }
	refresh_frame(&f, mut frame) or { panic(err) }
	mut facts := analyze_interface(mut f, &frame, calls) or { panic(err) }
	assert facts.interface.check == '', facts.interface.check
	return analyze_types(&f, &frame, &facts.interface, calls, ctx, mut facts.contract) or { panic(err) }
}

fn types_view(types &TypeFacts, value int) int {
	view := types.value(value).pointee
	assert view >= 0
	return view
}

fn test_type_loads_make_structure_pointer_and_field_shape() {
	mut f := types_function('struct_loads')
	p := types_read(mut f, 7)
	a := f.append(0, ir.Inst{ op: .load, bits: 32, a: p })
	address := types_offset(mut f, 0, p, 16)
	b := f.append(0, ir.Inst{ op: .load, a: address })
	widen := f.append(0, ir.Inst{ op: .zext, a: a })
	sum := f.append(0, ir.Inst{ op: .add, a: b, b: widen })
	types_return(mut f, 0, sum)
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{})
	value := types_entry_value(&f, 7)
	assert types.value(value).kind == .pointer
	assert types.value(value).evidence == .proven
	view := types.views[types_view(&types, value)]
	assert view.tag == type_tag(0x1000, 0)
	assert view.fields_len == 2
	assert types.fields[view.fields_start].offset == 0 && types.fields[view.fields_start].bits == 32
	assert types.fields[view.fields_start + 1].offset == 16 && types.fields[view.fields_start + 1].bits == 64
	assert types.value(f.resolve_value(b)).kind == .unknown
}

fn test_type_single_zero_access_is_pointer_without_structure() {
	mut f := types_function('one_field')
	p := types_read(mut f, 7)
	q := types_read(mut f, 6)
	value := f.append(0, ir.Inst{ op: .load, a: p, bits: 32 })
	address := types_offset(mut f, 0, q, 8)
	f.append(0, ir.Inst{ op: .store, a: address, b: value, bits: 32 })
	types_return(mut f, 0, -1)
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{})
	assert types.value(types_entry_value(&f, 7)).kind == .pointer
	assert types.value(types_entry_value(&f, 7)).pointee == -1
	view := types.views[types_view(&types, types_entry_value(&f, 6))]
	assert view.fields_len == 1 && types.fields[view.fields_start].offset == 8
	assert types.fields[view.fields_start].written
}

fn test_type_conflicting_pointer_and_float_evidence_remains_integer() {
	mut f := types_function('conflict')
	p := types_read(mut f, 7)
	loaded := f.append(0, ir.Inst{ op: .load, a: p })
	value := f.append(0, ir.Inst{ op: .fadd, a: p, b: loaded })
	f.append(0, ir.Inst{ op: .store, a: p, b: value })
	types_return(mut f, 0, -1)
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{})
	assert types.params.len > 0 && types.params[0].kind == .int_
	assert types.stats.conflicts >= 1
}

fn test_type_pointer_arithmetic_and_equality_propagate_in_both_directions() {
	mut f := types_function('pointer_arithmetic')
	p := types_read(mut f, 7)
	q := types_read(mut f, 6)
	r := types_read(mut f, 2)
	f.append(0, ir.Inst{ op: .load, a: p, bits: 8 })
	f.append(0, ir.Inst{ op: .load, a: q, bits: 8 })
	difference := f.append(0, ir.Inst{ op: .sub, a: q, b: p })
	address := types_offset(mut f, 0, p, 8)
	f.append(0, ir.Inst{ op: .store, a: address, b: difference })
	cmp := f.append(0, ir.Inst{ op: .eq, a: r, b: p, bits: 1 })
	value := f.append(0, ir.Inst{ op: .zext, a: cmp })
	types_return(mut f, 0, value)
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{})
	assert types.value(f.resolve_value(address)).kind == .pointer
	assert types.value(f.resolve_value(difference)).kind != .pointer
	assert types.value(types_entry_value(&f, 2)).kind == .pointer
}

fn test_type_fields_keep_gaps_overlaps_and_indexed_array_accesses() {
	mut f := types_function('overlapping_fields')
	p := types_read(mut f, 7)
	index := types_read(mut f, 6)
	for bits in [32, 64] {
		addr := types_offset(mut f, 0, p, 8)
		f.append(0, ir.Inst{ op: .load, a: addr, bits: bits })
	}
	for offset in [i64(12), 48, -8] {
		addr := types_offset(mut f, 0, p, offset)
		f.append(0, ir.Inst{ op: .load, a: addr, bits: if offset == 48 { 16 } else { 32 } })
	}
	shift := types_const(mut f, 0, 2, 64)
	scaled := f.append(0, ir.Inst{ op: .shl, a: index, b: shift })
	base := f.append(0, ir.Inst{ op: .add, a: p, b: scaled })
	addr := types_offset(mut f, 0, base, 64)
	f.append(0, ir.Inst{ op: .load, a: addr, bits: 32 })
	types_return(mut f, 0, -1)
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{})
	view := types.views[types_view(&types, types_entry_value(&f, 7))]
	assert view.fields_len == 4
	assert types.fields[view.fields_start].offset == 8 && types.fields[view.fields_start].bits == 32
	assert types.fields[view.fields_start + 1].offset == 8 && types.fields[view.fields_start + 1].bits == 64
	assert view.arrays_len == 1
	array := types.arrays[view.arrays_start]
	assert array.offset == 64 && array.stride == 4 && array.bits == 32
}

fn test_type_nested_pointer_fields_link_to_the_loaded_structure() {
	mut f := types_function('nested_fields')
	p := types_read(mut f, 7)
	address := types_offset(mut f, 0, p, 8)
	q := f.append(0, ir.Inst{ op: .load, a: address })
	for offset in [i64(4), 24] {
		addr := types_offset(mut f, 0, q, offset)
		f.append(0, ir.Inst{ op: .load, a: addr, bits: 32 })
	}
	types_return(mut f, 0, q)
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{})
	outer := types_view(&types, types_entry_value(&f, 7))
	inner := types_view(&types, f.resolve_value(q))
	assert outer != inner
	field := &types.fields[types.views[outer].fields_start]
	assert field.kind == .pointer && field.pointee == inner
	assert types.views[inner].fields_len == 2
}

fn test_type_linked_list_phi_has_self_recursive_field() {
	mut f := types_function('linked_list')
	p := types_read(mut f, 7)
	f.add_block(0x1010)
	f.add_block(0x1020)
	f.add_block(0x1030)
	f.append(0, ir.Inst{ op: .set_reg, reg: 3, a: p })
	f.set_term(0, ir.Term{ kind: .jump, target: 1 })
	current := f.append(1, ir.Inst{ op: .get_reg, reg: 3 })
	zero := types_const(mut f, 1, 0, 64)
	cmp := f.append(1, ir.Inst{ op: .eq, bits: 1, a: current, b: zero })
	f.set_term(1, ir.Term{ kind: .branch, cond: cmp, target: 3, other: 2 })
	f.append(2, ir.Inst{ op: .load, a: current, bits: 32 })
	address := types_offset(mut f, 2, current, 8)
	next := f.append(2, ir.Inst{ op: .load, a: address })
	f.append(2, ir.Inst{ op: .set_reg, reg: 3, a: next })
	f.set_term(2, ir.Term{ kind: .jump, target: 1 })
	types_return(mut f, 3, -1)
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{})
	view := types_view(&types, types_entry_value(&f, 7))
	assert types.views[view].fields_len == 2
	assert types.fields[types.views[view].fields_start + 1].pointee == view
}

fn test_type_indexed_element_reads_are_an_array_without_a_structure() {
	mut f := types_function('indexed_array')
	p := types_read(mut f, 7)
	index := types_read(mut f, 6)
	a := types_offset(mut f, 0, p, 8)
	x := f.append(0, ir.Inst{ op: .load, a: a })
	shift := types_const(mut f, 0, 3, 64)
	scaled := f.append(0, ir.Inst{ op: .shl, a: index, b: shift })
	b := f.append(0, ir.Inst{ op: .add, a: p, b: scaled })
	y := f.append(0, ir.Inst{ op: .load, a: b })
	f.append(0, ir.Inst{ op: .load, a: x, bits: 8 })
	f.append(0, ir.Inst{ op: .load, a: y, bits: 8 })
	types_return(mut f, 0, -1)
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{})
	assert types.value(types_entry_value(&f, 7)).kind == .pointer
	assert types.value(types_entry_value(&f, 7)).pointee == -1
}

fn test_type_image_address_stored_in_a_field_is_pointer_evidence() {
	mut f := types_function('constant_field')
	p := types_read(mut f, 7)
	value := types_read(mut f, 6)
	address := types_const(mut f, 0, 0x5d10, 64)
	f.append(0, ir.Inst{ op: .store, a: p, b: address })
	second := types_offset(mut f, 0, p, 8)
	f.append(0, ir.Inst{ op: .store, a: second, b: value })
	types_return(mut f, 0, -1)
	types := types_run(mut f, &TypeContext{
		image_addresses: {
			u64(0x5d10): true
		}
	}, &InterfaceContext{})
	view := types.views[types_view(&types, types_entry_value(&f, 7))]
	assert types.fields[view.fields_start].kind == .pointer
}

fn test_type_callee_summary_adopts_tags_and_records_argument_kind_votes() {
	mut f := types_function('callee_shape')
	p := types_read(mut f, 7)
	address := types_offset(mut f, 0, p, 8)
	f.append(0, ir.Inst{ op: .load, a: address })
	site := f.add_call(ir.CallSite{ target: 0x2000, args: [p], arg_regs: [7], writes: [0] })
	value := f.append(0, ir.Inst{ op: .call, imm: u64(site) })
	types_return(mut f, 0, value)
	mut reads := RegisterSet{}
	reads.insert(7)
	mut writes := RegisterSet{}
	writes.insert(0)
	mut shape := TypeShape{ result: .pointer, result_tag: type_tag(0x2000, 0) }
	shape.set_kind(0, .pointer)
	shape.tags[0] = type_tag(0x2000, 0)
	contract := FunctionContract{ known: true, reads: reads, writes: writes, params: ParamShape{ present: 1 }, result: ResultShape{ kind: .value, reg: 0, bits: 64 }, types: shape }
	types := types_run(mut f, &TypeContext{}, &InterfaceContext{
		contracts: {
			u64(0x2000): contract
		}
	})
	assert types.value(types_entry_value(&f, 7)).kind == .pointer
	assert types.calls.len == 1 && types.calls[0].ptr_args & 1 != 0
	assert types.result.kind == .pointer
	assert types.merges.len > 0
}

fn test_type_kind_demand_is_likely_without_narrowing_machine_state() {
	mut f := types_function('demand')
	p := types_read(mut f, 7)
	types_return(mut f, 0, p)
	types := types_run(mut f, &TypeContext{ demand: KindDemand{ param_ptr: 1, result_ptr: true } }, &InterfaceContext{ result_demand: ResultDemands{ int_result: .used } })
	assert types.params[0].kind == .pointer && types.params[0].evidence == .likely
	assert types.result.kind == .pointer && types.result.evidence == .likely
}

fn test_type_virtual_call_and_exact_vtable_store_keep_class_identity() {
	mut f := types_function('virtual')
	p := types_read(mut f, 7)
	vt := types_const(mut f, 0, 0x5000, 64)
	f.append(0, ir.Inst{ op: .store, a: p, b: vt })
	vptr := f.append(0, ir.Inst{ op: .load, a: p })
	address := types_offset(mut f, 0, vptr, 24)
	target := f.append(0, ir.Inst{ op: .load, a: address })
	site := f.add_call(ir.CallSite{ indirect: target, args: [p], arg_regs: [7], writes: [0] })
	value := f.append(0, ir.Inst{ op: .call, imm: u64(site) })
	types_return(mut f, 0, value)
	types := types_run(mut f, &TypeContext{
		this_class:      4
		vtable_classes:  {
			u64(0x5000): 4
		}
		class_sizes:     {
			4: u32(32)
		}
		image_addresses: {
			u64(0x5000): true
		}
	}, &InterfaceContext{})
	assert types.virtual_calls.len == 1
	call := types.virtual_calls[0]
	assert call.slot == 3 && call.class_id == 4 && call.exact == 0x5000
	assert types.this_reg == 7
	assert types.stats.class_views == 1
	mut built := false
	for fact in types.flow { if fact.kind == .built && fact.class_id == 4 { built = true } }
	assert built
}

fn types_class_context(this_class int) TypeContext {
	return TypeContext{
		this_class:      this_class
		vtable_classes:  {
			u64(0x9000): 0
			u64(0x9100): 1
			u64(0x9200): 2
		}
		class_sizes:     {
			0: u32(16)
			1: u32(32)
			2: u32(24)
		}
		class_bases:     [ClassInheritance{ derived: 1, base: 0 }]
		constructors:    {
			u64(0x3000): 2
		}
		rtti_classes:    {
			u64(0xa000): 0
			u64(0xa100): 1
			u64(0xa200): 2
		}
		image_addresses: {
			u64(0x9000): true
			u64(0x9100): true
			u64(0x9200): true
			u64(0x7000): true
		}
	}
}

fn types_call(mut f ir.Function, target u64, args []int, regs []int) int {
	site := f.add_call(ir.CallSite{ target: target, args: args, arg_regs: regs, writes: [0] })
	return f.append(0, ir.Inst{ op: .call, imm: u64(site) })
}

fn types_virtual(mut f ir.Function, object int, slot int) int {
	vptr := f.append(0, ir.Inst{ op: .load, a: object })
	address := types_offset(mut f, 0, vptr, slot * 8)
	target := f.append(0, ir.Inst{ op: .load, a: address })
	site := f.add_call(ir.CallSite{ indirect: target, args: [object], arg_regs: [7], writes: [0] })
	return f.append(0, ir.Inst{ op: .call, imm: u64(site) })
}

fn types_flow_local(types &TypeFacts, kind FlowKind, slot int) int {
	for fact in types.flow { if fact.kind == kind && fact.slot == slot { return fact.value } }
	return -1
}

fn types_setter() ir.Function {
	mut f := types_function('setter')
	p := types_read(mut f, 7)
	value := types_read(mut f, 6)
	field := types_offset(mut f, 0, p, 16)
	f.append(0, ir.Inst{ op: .store, a: field, b: value })
	address := types_offset(mut f, 0, p, 8)
	object := f.append(0, ir.Inst{ op: .load, a: address })
	types_virtual(mut f, object, 3)
	types_call(mut f, 0x5000, [value], [7])
	types_return(mut f, 0, -1)
	return f
}

fn test_type_flow_records_parameters_fields_calls_and_receiver_uses() {
	mut f := types_setter()
	ctx := types_class_context(0)
	types := types_run(mut f, &ctx, &InterfaceContext{})
	this_value := types_flow_local(&types, .parameter, 0)
	value := types_flow_local(&types, .parameter, 1)
	assert this_value >= 0 && value >= 0
	mut stored := false
	mut passed := false
	mut loaded := -1
	for fact in types.flow {
		if fact.kind == .store && fact.value == value && fact.object == this_value && fact.offset == 16 {
			stored = true
		}
		if fact.kind == .argument && fact.value == value && fact.callee == 0x5000 && fact.slot == 0 {
			passed = true
		}
		if fact.kind == .load && fact.object == this_value && fact.offset == 8 {
			loaded = fact.value
		}
	}
	assert stored && passed && loaded >= 0
	mut receiver := false
	mut this_typed := false
	for local in types.flow_locals {
		if local.value == loaded {
			receiver = local.printed && local.virtual_calls == 1 && local.slots == 4 && local.class_id < 0
		}
		if local.value == this_value { this_typed = local.this_ && local.class_id == 0 }
	}
	assert receiver && this_typed
}

fn test_type_flow_second_pass_types_receiver_from_fixed_point() {
	mut f := types_setter()
	ctx := types_class_context(0)
	first := types_run(mut f, &ctx, &InterfaceContext{})
	mut object := -1
	for fact in first.flow {
		if fact.kind == .load && fact.offset == 8 {
			object = fact.value
			break
		}
	}
	assert object >= 0
	mut second_f := types_setter()
	second_base := ctx.clone()
	second_ctx := TypeContext{
		...second_base
		flow: {
			object: 1
		}
	}
	second := types_run(mut second_f, &second_ctx, &InterfaceContext{})
	assert second.virtual_calls.len == 1 && second.virtual_calls[0].class_id == 1
	assert second.stats.flow_views == 1
}

fn test_type_flow_allocations_global_cells_and_addressed_frame_cells() {
	mut f := types_function('allocation')
	sp := types_read(mut f, 4)
	input := types_read(mut f, 7)
	object := types_call(mut f, 0x2000, [input], [7])
	types_call(mut f, 0x3000, [object], [7])
	global := types_const(mut f, 0, 0x7000, 64)
	f.append(0, ir.Inst{ op: .store, a: global, b: object })
	address := types_offset(mut f, 0, sp, -16)
	types_call(mut f, 0x5000, [address], [7])
	loaded := f.append(0, ir.Inst{ op: .load, a: address })
	result := types_virtual(mut f, loaded, 1)
	types_return(mut f, 0, result)
	ctx := types_class_context(-1)
	types := types_run(mut f, &ctx, &InterfaceContext{})
	mut allocation := -1
	mut frame_value := -1
	mut arg_frame := false
	for fact in types.flow {
		if fact.kind == .result && fact.callee == 0x2000 { allocation = fact.value }
		if fact.kind == .frame_load && fact.offset == -16 { frame_value = fact.value }
		if fact.kind == .argument_frame && fact.offset == -16 && fact.callee == 0x5000 {
			arg_frame = true
		}
	}
	assert allocation >= 0 && frame_value >= 0 && arg_frame
	mut built := false
	mut stored := false
	mut virtual_result := false
	for fact in types.flow {
		if fact.value == allocation && fact.kind == .built && fact.class_id == 2 { built = true }
		if fact.value == allocation && fact.kind == .global_store && fact.address == 0x7000 {
			stored = true
		}
		if fact.kind == .virtual_result && fact.object == frame_value && fact.slot == 1 {
			virtual_result = true
		}
	}
	assert built && stored && virtual_result
}

fn test_type_flow_dynamic_cast_uses_two_valid_rtti_records() {
	for known in [true, false] {
		mut f := types_function('cast')
		p := types_read(mut f, 7)
		from := types_const(mut f, 0, if known { 0xa000 } else { 0xb000 }, 64)
		to := types_const(mut f, 0, 0xa100, 64)
		zero := types_const(mut f, 0, 0, 64)
		value := types_call(mut f, 0x6000, [p, from, to, zero], [7, 6, 2, 1])
		result := types_virtual(mut f, value, 2)
		types_return(mut f, 0, result)
		ctx := types_class_context(-1)
		types := types_run(mut f, &ctx, &InterfaceContext{})
		assert types.virtual_calls.len == 1
		assert types.virtual_calls[0].class_id == if known { 1 } else { -1 }
	}
}

fn test_type_flow_frame_object_is_distinguished_from_plain_frame_address() {
	for vtable in [true, false] {
		mut f := types_function('frame_object')
		sp := types_read(mut f, 4)
		address := types_offset(mut f, 0, sp, -32)
		if vtable {
			table := types_const(mut f, 0, 0x9100, 64)
			f.append(0, ir.Inst{ op: .store, a: address, b: table })
		}
		global := types_const(mut f, 0, 0x7000, 64)
		f.append(0, ir.Inst{ op: .store, a: global, b: address })
		types_call(mut f, 0x5000, [address], [7])
		types_return(mut f, 0, -1)
		ctx := types_class_context(-1)
		types := types_run(mut f, &ctx, &InterfaceContext{})
		mut built := -1
		mut stored := -1
		mut passed := -1
		for fact in types.flow {
			if fact.kind == .built && fact.class_id == 1 { built = fact.value }
			if fact.kind == .global_store && fact.address == 0x7000 { stored = fact.value }
			if fact.kind == .argument && fact.callee == 0x5000 { passed = fact.value }
		}
		if vtable {
			assert built >= 0 && built == stored && built == passed
		} else {
			assert built == -1 && stored == -1
		}
	}
}
