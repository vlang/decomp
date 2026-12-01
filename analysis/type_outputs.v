// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Published value types, demand votes and cross-function layout links from infer.rs.
module analysis

import ir

fn type_narrow_use(f &ir.Function, entry int, bits int) int {
	for id, inst in f.insts {
		if inst.op == .trunc && inst.a == entry && inst.bits == bits { return id }
	}
	return -1
}

fn type_returned_value(f &ir.Function, iface &FunctionInterface, mut work TypeWork, value int) (ValueType, u16) {
	mut chosen := value
	i := f.insts[value]
	if i.op in [.zext, .sext] && i.a >= 0 && f.insts[i.a].bits == iface.result.shape.bits {
		chosen = i.a
	}
	root := work.root(chosen)
	mut flags := work.flags[root]
	if chosen != value && i.op == .sext { flags |= ty_signed }
	mut vt, _ := type_decide(flags, f.insts[chosen].bits)
	if vt.kind == .pointer { vt.pointee = work.views[root] }
	return vt, flags & (ty_signed | ty_unsigned)
}

fn type_outputs(f &ir.Function, iface &FunctionInterface, mut work TypeWork, mut out TypeFacts) {
	for id, inst in f.insts {
		if inst.op == .nop || !inst.op.has_value() || type_const(f, id) || inst.bits == 0 {
			continue
		}
		root := work.root(id)
		mut vt, conflict := type_decide(work.flags[root], inst.bits)
		if conflict && root == id { out.stats.conflicts++ }
		if vt.kind == .pointer {
			vt.pointee = work.views[root]
			out.stats.pointer_values++
		} else if vt.kind == .float_ {
			out.stats.float_values++
		} else if vt.kind == .int_ && vt.signed {
			out.stats.signed_values++
		} else {
			continue
		}
		out.values << TypedValue{ value: id, type_: vt }
	}
	for param in iface.params {
		entry := if param.loc.kind == .register { type_entry(&work, param.loc.reg) } else { -1 }
		mut vt := type_of_value(f, mut work, entry)
		if entry >= 0 && param.class == .int_ && param.bits < f.insts[entry].bits {
			narrow := type_narrow_use(f, entry, param.bits)
			if narrow >= 0 {
				flags := work.flags_of(narrow) | (work.flags_of(entry) & (ty_signed | ty_unsigned))
				vt, _ = type_decide(flags, param.bits)
			}
			if vt.kind != .int_ { vt = ValueType{} }
		}
		if vt.kind == .unknown && param.class == .float_ { vt.kind = .float_ }
		if param.evidence == .asserted { vt.evidence = .asserted }
		out.params << vt
	}
	mut signed := false
	mut unsigned := false
	for index, value in work.returned {
		vt, sign := type_returned_value(f, iface, mut work, value)
		signed = signed || sign & ty_signed != 0
		unsigned = unsigned || sign & ty_unsigned != 0
		if index == 0 {
			out.result = vt
		} else if vt.kind != out.result.kind {
			out.result = ValueType{}
			break
		} else {
			out.result.evidence = out.result.evidence.and(vt.evidence)
			if vt.pointee != out.result.pointee { out.result.pointee = -1 }
		}
	}
	if out.result.kind == .int_ { out.result.signed = signed && !unsigned }
	out.result_sign_known = signed || unsigned
	out.result_signed = signed && !unsigned
	if out.result.kind == .unknown && iface.result.shape.kind == .value && ir.is_vector_register(iface.result.shape.reg) {
		out.result.kind = .float_
	}
}

fn type_flow_result(ctx &TypeContext, mut work TypeWork, mut out TypeFacts) {
	if -1 in ctx.flow && out.result.kind == .pointer {
		class_id := ctx.flow[-1]
		mut derived := true
		for value in work.returned {
			root := work.root(value)
			view := work.views[root]
			if view >= 0 && !type_derives(ctx, tag_class(out.views[view].tag), class_id) {
				derived = false
			}
		}
		if derived {
			tag := class_tag(u32(class_id))
			mut chosen := -1
			for index, view in out.views {
				if view.tag == tag {
					chosen = index
					break
				}
			}
			if chosen < 0 {
				chosen = out.views.len
				out.views << StructView{ tag: tag, fields_start: out.fields.len, arrays_start: out.arrays.len }
				out.stats.views++
			}
			out.result.pointee = chosen
		}
	}
	if out.result.pointee >= 0 { out.result_class = tag_class(out.views[out.result.pointee].tag) }
}

fn type_pointer_vote(f &ir.Function, mut work TypeWork, value int) int {
	if value < 0 || value >= f.insts.len || f.insts[value].bits != 64 || type_const(f, value) {
		return -1
	}
	vt := type_of_value(f, mut work, value)
	if vt.kind == .pointer && vt.evidence == .proven { return 1 }
	return if vt.kind in [.int_, .float_] { 0 } else { -1 }
}

fn type_call_kinds(f &ir.Function, iface &FunctionInterface, mut work TypeWork, mut out TypeFacts) {
	for call in iface.calls {
		if call.target == 0 || call.callee != .summary { continue }
		mut ptr_args := u16(0)
		mut other_args := u16(0)
		for index in call.args_start .. call.args_start + call.args_len {
			arg := &iface.args[index]
			if arg.loc.kind != .register { continue }
			slot := argument_slot(f.abi, arg.loc.reg)
			if slot < 0 { continue }
			vote := type_pointer_vote(f, mut work, arg.value)
			if vote == 1 {
				ptr_args |= u16(1) << slot
			} else if vote == 0 {
				other_args |= u16(1) << slot
			}
		}
		vote := if call.tail {
			-1
		} else {
			type_pointer_vote(f, mut work, type_call_def(f, call.call, call.results[0]))
		}
		out.calls << CallKinds{ target: call.target, ptr_args: ptr_args, other_args: other_args, result_known: vote >= 0, result_ptr: vote == 1 }
	}
}

fn type_shape(f &ir.Function, iface &FunctionInterface, out &TypeFacts, mut contract FunctionContract) {
	mut shape := TypeShape{}
	for index, param in iface.params {
		if param.loc.kind != .register || index >= out.params.len { continue }
		slot := argument_slot(f.abi, param.loc.reg)
		if slot < 0 { continue }
		vt := out.params[index]
		shape.set_kind(slot, vt.kind)
		if vt.signed { shape.signed |= u16(1) << slot }
		if vt.evidence != .proven && vt.kind != .unknown { shape.likely |= u16(1) << slot }
		if vt.pointee >= 0 && slot < 8 { shape.tags[slot] = out.views[vt.pointee].tag }
	}
	if iface.result.shape.kind == .value {
		shape.result = out.result.kind
		shape.result_signed = out.result.signed
		shape.result_likely = out.result.evidence != .proven
		if out.result.pointee >= 0 { shape.result_tag = out.views[out.result.pointee].tag }
	}
	contract.types = shape
}

fn type_first_role(f &ir.Function, iface &FunctionInterface, out &TypeFacts) u8 {
	for index, param in iface.params {
		if param.loc.kind != .register || argument_slot(f.abi, param.loc.reg) != 0 || index >= out.params.len {
			continue
		}
		vt := out.params[index]
		if vt.pointee < 0 { return 0 }
		view := out.views[vt.pointee]
		mut write_only := view.fields_len >= 2
		for pos in view.fields_start .. view.fields_start + view.fields_len {
			if !out.fields[pos].written || out.fields[pos].read { write_only = false }
		}
		mut role := if write_only { type_first_write_only } else { u8(0) }
		if out.result.pointee == vt.pointee && iface.result.shape.kind == .value {
			role |= type_first_returned
		}
		return role
	}
	return 0
}

fn type_value_tag(mut work TypeWork, out &TypeFacts, value int) u64 {
	root := work.root(value)
	if root < 0 || work.views[root] < 0 { return 0 }
	tag := out.views[work.views[root]].tag
	return if tag_record(tag) < 0 { tag } else { u64(0) }
}

fn type_links(f &ir.Function, iface &FunctionInterface, mut work TypeWork, mut out TypeFacts) {
	for call in iface.calls {
		if call.callee != .unknown || call.target == 0 { continue }
		for index in call.args_start .. call.args_start + call.args_len {
			arg := &iface.args[index]
			if arg.loc.kind != .register || type_const(f, arg.value) { continue }
			slot := argument_slot(f.abi, arg.loc.reg)
			if slot < 0 || slot >= 8 { continue }
			tag := type_value_tag(mut work, &out, arg.value)
			if tag != 0 { out.links << TypeLink{ tag: tag, callee: call.target, slot: slot } }
		}
		value := type_call_def(f, call.call, call.results[0])
		if value >= 0 {
			tag := type_value_tag(mut work, &out, value)
			if tag != 0 {
				out.links << TypeLink{ tag: tag, callee: call.target, slot: type_result_slot }
			}
		}
	}
	out.links.sort_with_compare(type_link_compare)
	mut unique := []TypeLink{}
	for link in out.links { if unique.len == 0 || unique.last() != link { unique << link } }
	out.links = unique
}

fn type_passes(f &ir.Function, ctx &TypeContext, iface &FunctionInterface, mut work TypeWork, mut out TypeFacts) {
	for call in iface.calls {
		if call.target == 0 || call.callee !in [.summary, .unknown] { continue }
		mut value := -1
		for index in call.args_start .. call.args_start + call.args_len {
			arg := &iface.args[index]
			if arg.loc.kind == .register && argument_slot(f.abi, arg.loc.reg) == 0 {
				value = arg.value
				break
			}
		}
		if value < 0 || f.insts[value].bits != 64 { continue }
		mut key := ObjectKey{}
		mut found := false
		if address := constant(f, value) {
			if ctx.image_addresses[address] {
				key = ObjectKey{ kind: .global, address: address }
				found = true
			}
		} else if address := type_constant_offset(f, value) {
			base := f.insts[address.base]
			if base.op == .entry_reg && base.reg == ir.stack_register(f.abi) && address.offset < 0 && address.offset >= -2147483648 {
				key = ObjectKey{ kind: .frame, offset: address.offset }
				found = true
			} else if address.offset != 0 {
				if address.offset > 0 && address.offset < type_max_offset {
					tag := type_value_tag(mut work, &out, address.base)
					if tag != 0 {
						key = ObjectKey{ kind: .member, tag: tag, offset: address.offset }
						found = true
					}
				}
			} else {
				mut known := false
				for shape in work.call_shapes {
					if shape.call == call.call && shape.block == call.block && shape.shape.tags[0] != 0 {
						known = true
						break
					}
				}
				if !known {
					tag := type_value_tag(mut work, &out, value)
					if tag_owner(tag) != 0 && u16(tag) >= type_local_base {
						key = ObjectKey{ kind: .struct_, tag: tag }
						found = true
					}
				}
			}
		}
		if found {
			pass := ObjectPass{ key: key, callee: call.target }
			if pass !in out.passes { out.passes << pass }
		}
	}
	out.passes.sort_with_compare(type_pass_compare)
}
