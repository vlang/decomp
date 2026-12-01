// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Per-function evidence and union-find translation of fd-analysis/types/infer.rs.
module analysis

import ir

const ty_addr = u16(1)
const ty_ptr = u16(2)
const ty_ptr_likely = u16(4)
const ty_float = u16(8)
const ty_signed = u16(16)
const ty_unsigned = u16(32)
const ty_not_ptr = u16(64)
const ty_frame = u16(128)
const ty_origin = u16(256)
const ty_returned = u16(512)
const ty_float_likely = u16(1024)
const ty_init_const = u16(2048)
const ty_stepped = u16(4096)
const ty_asserted = u16(8192)
const ty_pointer = ty_addr | ty_ptr

struct TypeAccess {
mut:
	base   int
	offset i64
	bits   int
	write  bool
	value  int
	stride u32
	root   int
}

struct TaggedValue {
mut:
	value int
	tag   u64
}

struct ClassedValue {
mut:
	value    int
	class_id int
}

struct FieldPointee {
	field int
	root  int
}

enum ClassSource {
	this_
	built
	flow
	bound
}

struct ClassedRoot {
	root     int
	class_id int
	why      ClassSource
}

struct FrameObject {
	offset   i64
	class_id int
}

struct CallTypeShape {
	call  int
	block int
	shape TypeShape
}

struct TypeWork {
mut:
	parent        []int
	flags         []u16
	used          []bool
	entry         []int
	returned      []int
	accesses      []TypeAccess
	adopted       []TaggedValue
	records       []ClassedValue
	casts         []ClassedValue
	flow_roots    []ClassedValue
	views         []int
	pointees      []FieldPointee
	classed       []ClassedRoot
	this_value    int = -1
	this_class    int = -1
	this_reg      int = -1
	vptr_roots    []int
	frame_objects []FrameObject
	call_shapes   []CallTypeShape
}

fn (mut work TypeWork) root(value int) int {
	if value < 0 || value >= work.parent.len { return -1 }
	mut x := value
	for work.parent[x] != x {
		p := work.parent[x]
		grand := work.parent[p]
		work.parent[x] = grand
		x = grand
	}
	return x
}

fn (mut work TypeWork) union(a int, b int) bool {
	ra := work.root(a)
	rb := work.root(b)
	if ra < 0 || rb < 0 || ra == rb { return false }
	root := if ra < rb { ra } else { rb }
	child := if ra < rb { rb } else { ra }
	work.parent[child] = root
	work.flags[root] |= work.flags[child]
	return true
}

fn type_const(f &ir.Function, value int) bool {
	return value < 0 || value >= f.insts.len || f.insts[value].op in [.constant, .undef]
}

fn (mut work TypeWork) flags_of(value int) u16 {
	root := work.root(value)
	return if root >= 0 { work.flags[root] } else { u16(0) }
}

fn (mut work TypeWork) mark(f &ir.Function, value int, flags u16) bool {
	if type_const(f, value) { return false }
	root := work.root(value)
	if root < 0 { return false }
	old := work.flags[root]
	work.flags[root] |= flags
	return old != work.flags[root]
}

fn type_entry(work &TypeWork, reg int) int {
	return if reg >= 0 && reg < work.entry.len { work.entry[reg] } else { -1 }
}

fn type_call_def(f &ir.Function, call int, reg int) int {
	if call < 0 || reg < 0 { return -1 }
	if call < f.insts.len && f.insts[call].op == .call && reg == f.calls[int(f.insts[call].imm)].effective_result_register(f.abi) {
		return call
	}
	for id, inst in f.insts {
		if inst.op == .get_reg && inst.reg == reg && inst.imm == u64(call + 1) { return id }
	}
	return -1
}

fn type_used(f &ir.Function, iface &FunctionInterface, mut work TypeWork) {
	for id, inst in f.insts {
		if inst.op in [.nop, .set_reg, .phi] { continue }
		if inst.op == .select {
			if inst.a >= 0 { work.used[inst.a] = true }
			continue
		}
		if inst.op == .call {
			target := f.calls[int(inst.imm)].indirect
			if target >= 0 { work.used[target] = true }
			continue
		}
		for value in f.value_operands(id) { if value >= 0 { work.used[value] = true } }
	}
	for block in f.blocks {
		if block.term.kind == .branch && block.term.cond >= 0 { work.used[block.term.cond] = true }
		if block.term.kind in [.tail_call, .indirect_jump] && block.term.value >= 0 {
			work.used[block.term.value] = true
		}
	}
	for call in iface.calls {
		for index in call.args_start .. call.args_start + call.args_len {
			value := iface.args[index].value
			if value >= 0 && value < work.used.len { work.used[value] = true }
		}
	}
	for _ in 0 .. 8 {
		mut changed := false
		for id, inst in f.insts {
			if !work.used[id] || inst.op !in [.select, .phi, .copy] { continue }
			for value in f.value_operands(id) {
				if value >= 0 && !work.used[value] {
					work.used[value] = true
					changed = true
				}
			}
		}
		if !changed { break }
	}
}

fn type_copies(f &ir.Function, ctx &TypeContext, iface &FunctionInterface, mut work TypeWork) {
	type_used(f, iface, mut work)
	result_reg := if iface.result.shape.kind == .value { iface.result.shape.reg } else { -1 }
	for id, inst in f.insts {
		if inst.op == .copy && inst.a >= 0 && !type_const(f, inst.a) && inst.bits == f.insts[inst.a].bits {
			work.union(id, inst.a)
		}
		if inst.op == .get_reg && inst.imm > 0 {
			call := int(inst.imm - 1)
			if call < f.insts.len && f.insts[call].op == .call && inst.reg == f.calls[int(f.insts[call].imm)].effective_result_register(f.abi) && inst.bits == f.insts[call].bits {
				work.union(id, call)
			}
		}
		if !work.used[id] { continue }
		if inst.op == .phi {
			for input in f.phis[int(inst.imm)].inputs {
				value := resolved(f, input.value)
				if value < 0 || inst.bits != f.insts[value].bits { continue }
				if type_const(f, value) {
					if address := constant(f, value) {
						if !ctx.image_addresses[address] { work.mark(f, id, ty_init_const) }
					} else {
						work.mark(f, id, ty_init_const)
					}
				} else {
					work.union(id, value)
				}
			}
		} else if inst.op == .select {
			for value in [inst.b, inst.c] { if !type_const(f, value) { work.union(id, value) } }
		}
	}
	for block in f.blocks {
		if block.term.kind != .ret || result_reg < 0 { continue }
		mut value := snapshot_value(&block.register_out, result_reg)
		if value < 0 && result_reg == ir.result_register(f.abi) { value = block.term.value }
		value = resolved(f, value)
		if !type_const(f, value) {
			work.mark(f, value, ty_returned)
			work.returned << value
		}
	}
	for id, inst in f.insts {
		if inst.op !in [.add, .sub] { continue }
		mut x := -1
		if !type_const(f, inst.a) && type_const(f, inst.b) {
			x = inst.a
		} else if inst.op == .add && type_const(f, inst.a) && !type_const(f, inst.b) {
			x = inst.b
		}
		if x >= 0 && work.root(x) == work.root(id) { work.mark(f, id, ty_stepped) }
	}
}

fn type_ops(f &ir.Function, mut work TypeWork) {
	for id, inst in f.insts {
		mut args := u16(0)
		mut result := u16(0)
		match inst.op {
			.entry_reg {
				result = if inst.reg == ir.stack_register(f.abi) { ty_frame } else { ty_origin }
			}
			.phi, .get_reg, .call { result = ty_origin }
			.load {
				if inst.bits == 64 { result = ty_origin }
			}
			.fadd, .fsub, .fmul, .fdiv, .fsqrt, .ffma, .fround, .fconvert {
				args = ty_float
				if inst.bits in [32, 64] { result = ty_float }
			}
			.feq, .flt, .fle, .funordered { args = ty_float }
			.sitofp {
				args = ty_signed
				result = ty_float
			}
			.fptosi_trunc, .fptosi_round {
				args = ty_float
				result = ty_signed
			}
			.slt, .sle, .sgt, .sge, .smin, .smax, .mul_hi_s { args = ty_signed }
			.ult, .ule, .ugt, .uge, .umin, .umax, .mul_hi_u { args = ty_unsigned }
			.sdiv, .srem, .sdiv_wide, .srem_wide {
				args = ty_signed | ty_not_ptr
				result = args
			}
			.udiv, .urem, .udiv_wide, .urem_wide {
				args = ty_unsigned
				result = ty_unsigned | ty_not_ptr
			}
			.ashr, .sext { work.mark(f, inst.a, ty_signed) }
			.lshr { work.mark(f, inst.a, ty_unsigned) }
			.mul, .shl { result = ty_not_ptr }
			else {}
		}
		if result != 0 { work.mark(f, id, result) }
		if args != 0 {
			for value in f.value_operands(id) { work.mark(f, value, args) }
		}
	}
}

fn type_kind_flags(kind TypeKind, signed bool, likely bool) u16 {
	return match kind {
		.pointer {
			if likely { ty_ptr_likely } else { ty_ptr }
		}
		.float_ {
			if likely { ty_float_likely } else { ty_float }
		}
		.int_ {
			if signed { ty_signed } else { u16(0) }
		}
		.unknown { u16(0) }
	}
}

fn type_proto_value(f &ir.Function, mut work TypeWork, value int, class ValueClass, bits int, ctype CType, has_ctype bool, evidence Evidence) {
	if value < 0 || value >= f.insts.len { return }
	width := f.insts[value].bits
	likely := evidence == .likely
	mut flags := u16(0)
	if class == .pointer && width == 64 {
		if has_ctype && ctype.record >= 0 && !type_const(f, value) {
			work.records << ClassedValue{ value: value, class_id: ctype.record }
		}
		flags = if likely { ty_ptr_likely } else { ty_ptr }
	} else if class == .float_ {
		flags = if likely { ty_float_likely } else { ty_float }
	} else if class == .int_ && bits == width {
		sign := if has_ctype {
			if ctype.signed { ty_signed } else { ty_unsigned }
		} else {
			u16(0)
		}
		flags = if likely { sign } else { ty_not_ptr | sign }
	}
	work.mark(f, value, flags | if evidence == .asserted { ty_asserted } else { u16(0) })
}

fn type_cast_class(f &ir.Function, ctx &TypeContext, iface &FunctionInterface, call CallArguments) int {
	if call.target == 0 { return -1 }
	mut infos := [-1, -1, -1, -1]!
	for index in call.args_start .. call.args_start + call.args_len {
		arg := &iface.args[index]
		if arg.loc.kind != .register || arg.value < 0 { continue }
		slot := argument_slot(f.abi, arg.loc.reg)
		if slot < 0 || slot >= 4 { continue }
		if value := constant(f, arg.value) {
			if value in ctx.rtti_classes { infos[slot] = ctx.rtti_classes[value] }
		}
	}
	if infos[1] >= 0 && infos[2] >= 0 { return infos[2] }
	if infos[2] >= 0 && infos[3] >= 0 { return infos[3] }
	return -1
}

fn type_call_evidence(f &ir.Function, ctx &TypeContext, interface_ctx &InterfaceContext, iface &FunctionInterface, mut work TypeWork) {
	for call in iface.calls {
		result := type_call_def(f, call.call, call.results[0])
		cast := type_cast_class(f, ctx, iface, call)
		if result >= 0 && cast >= 0 {
			work.mark(f, result, ty_ptr_likely)
			work.casts << ClassedValue{ value: result, class_id: cast }
		}
		callee := callee_view(interface_ctx, call.address, call.target)
		if callee.kind == .summary {
			abi := callee.contract.effective_abi(f.abi)
			shape := if callee.target in ctx.param_types {
				ctx.param_types[callee.target]
			} else {
				callee.contract.types
			}
			work.call_shapes << CallTypeShape{ call: call.call, block: call.block, shape: shape }
			for index in call.args_start .. call.args_start + call.args_len {
				arg := &iface.args[index]
				if arg.loc.kind != .register || arg.value < 0 { continue }
				slot := argument_slot(abi, arg.loc.reg)
				if slot < 0 { continue }
				work.mark(f, arg.value, type_kind_flags(shape.kind(slot), shape.signed & (u16(1) << slot) != 0, callee.evidence == .likely || shape.likely & (u16(1) << slot) != 0))
				if slot < 8 && shape.tags[slot] != 0 && f.insts[arg.value].bits == 64 && !type_const(f, arg.value) {
					work.adopted << TaggedValue{ value: arg.value, tag: shape.tags[slot] }
				}
			}
			if result >= 0 {
				work.mark(f, result, type_kind_flags(shape.result, shape.result_signed, callee.evidence == .likely || shape.result_likely))
				if shape.result_tag != 0 {
					work.adopted << TaggedValue{ value: result, tag: shape.result_tag }
				}
			}
		} else if callee.kind == .prototype {
			proto := callee_prototype(interface_ctx, callee)
			types := if callee.site_override {
				ctx.site_prototype_types[callee.prototype_address].clone()
			} else {
				ctx.prototype_types[callee.target].clone()
			}
			for index in 0 .. proto.params.len {
				if index >= call.args_len { break }
				arg := &iface.args[call.args_start + index]
				param := &proto.params[index]
				ctype := if index < types.params.len { types.params[index] } else { CType{} }
				type_proto_value(f, mut work, arg.value, param.class, param.bits, ctype, index < types.params.len, callee.evidence)
			}
			if result >= 0 && proto.result.kind == .value {
				type_proto_value(f, mut work, result, proto.result_class, proto.result.bits, types.result, types.has_result, callee.evidence)
			}
		}
	}
}

fn type_own_evidence(f &ir.Function, ctx &TypeContext, interface_ctx &InterfaceContext, iface &FunctionInterface, mut work TypeWork) {
	if interface_ctx.has_own {
		for index, param in interface_ctx.own.params {
			if param.loc.kind != .register { continue }
			value := type_entry(&work, param.loc.reg)
			ctype := if index < ctx.own.params.len { ctx.own.params[index] } else { CType{} }
			type_proto_value(f, mut work, value, param.class, param.bits, ctype, ctx.has_own && index < ctx.own.params.len, if interface_ctx.own.asserted {
				.asserted
			} else {
				interface_ctx.own.evidence
			})
		}
		if interface_ctx.own.result.kind == .value {
			for value in work.returned {
				type_proto_value(f, mut work, value, interface_ctx.own.result_class, interface_ctx.own.result.bits, ctx.own.result, ctx.has_own && ctx.own.has_result, if interface_ctx.own.asserted {
					.asserted
				} else {
					interface_ctx.own.evidence
				})
			}
		}
	}
	for param in iface.params {
		if param.loc.kind != .register { continue }
		slot := argument_slot(f.abi, param.loc.reg)
		if slot >= 0 && ctx.demand.param_ptr & (u16(1) << slot) != 0 {
			work.mark(f, type_entry(&work, param.loc.reg), ty_ptr_likely)
		}
	}
	if ctx.demand.result_ptr {
		for value in work.returned { work.mark(f, value, ty_ptr_likely) }
	}
	if ctx.this_class >= 0 {
		regs := ir.argument_registers(f.abi)
		mut chosen := 0
		first := type_entry(&work, regs[0])
		mut returns_first := work.returned.len > 0
		for value in work.returned { if value != first { returns_first = false } }
		if ctx.return_slot_first && returns_first { chosen = 1 }
		value := type_entry(&work, regs[chosen])
		if value >= 0 && f.insts[value].bits == 64 {
			work.mark(f, value, ty_ptr_likely)
			work.this_value = value
			work.this_class = ctx.this_class
			work.this_reg = regs[chosen]
		}
	}
	for value, class_id in ctx.flow {
		if value >= 0 && value < f.insts.len && f.insts[value].op != .nop && f.insts[value].bits == 64 {
			work.mark(f, value, ty_ptr_likely)
			work.flow_roots << ClassedValue{ value: value, class_id: class_id }
		}
	}
}

fn type_index_stride(f &ir.Function, value int) u32 {
	if value < 0 || value >= f.insts.len { return 0 }
	i := f.insts[value]
	if i.op == .mul {
		c := constant(f, i.b) or { constant(f, i.a) or { return 0 } }
		return if c > 0 && c <= 0xffffffff { u32(c) } else { u32(0) }
	}
	if i.op == .shl {
		c := constant(f, i.b) or { return 0 }
		return if c < 31 { u32(1) << c } else { u32(0) }
	}
	return if i.op in [.zext, .sext] { u32(1) } else { u32(0) }
}

fn type_index_like(f &ir.Function, mut work TypeWork, value int) u32 {
	stride := type_index_stride(f, value)
	if stride != 0 { return stride }
	flags := work.flags_of(value)
	counter := flags & (ty_init_const | ty_stepped) == (ty_init_const | ty_stepped) && flags & ty_pointer == 0
	return if counter || (flags & (ty_not_ptr | ty_signed) != 0 && flags & ty_pointer == 0) {
		u32(1)
	} else {
		u32(0)
	}
}

struct TypeAddress {
	base   int
	offset i64
	stride u32
}

fn type_decompose(f &ir.Function, mut work TypeWork, address int) ?TypeAddress {
	mut value := resolved(f, address)
	mut offset := i64(0)
	mut stride := u32(0)
	for _ in 0 .. 16 {
		if value < 0 { return none }
		i := f.insts[value]
		if i.op == .add {
			if c := constant(f, i.b) {
				offset += i64(c)
				value = resolved(f, i.a)
				continue
			}
			if c := constant(f, i.a) {
				offset += i64(c)
				value = resolved(f, i.b)
				continue
			}
			ia := type_index_like(f, mut work, i.a)
			ib := type_index_like(f, mut work, i.b)
			pa := work.flags_of(i.a) & (ty_pointer | ty_ptr_likely)
			pb := work.flags_of(i.b) & (ty_pointer | ty_ptr_likely)
			mut a_is_base := false
			if ia == 0 && ib != 0 {
				a_is_base = true
			} else if ia != 0 && ib == 0 {
				a_is_base = false
			} else if pa != 0 && pb == 0 {
				a_is_base = true
			} else if pb != 0 && pa == 0 {
				a_is_base = false
			} else {
				return TypeAddress{ base: value, offset: offset, stride: stride }
			}
			index := if a_is_base { ib } else { ia }
			if index > stride { stride = index }
			if stride == 0 { stride = 1 }
			value = resolved(f, if a_is_base { i.a } else { i.b })
		} else if i.op == .sub {
			c := constant(f, i.b) or { return none }
			offset -= i64(c)
			value = resolved(f, i.a)
		} else if i.op in [.constant, .undef] {
			return none
		} else {
			break
		}
	}
	if type_index_like(f, mut work, value) != 0 { return none }
	return TypeAddress{ base: value, offset: offset, stride: stride }
}

fn type_memory(f &ir.Function, mut work TypeWork) {
	for id, inst in f.insts {
		if inst.op !in [.load, .store] || inst.a < 0 || f.insts[inst.a].bits != 64 { continue }
		address := type_decompose(f, mut work, inst.a) or { continue }
		if work.flags_of(address.base) & ty_frame != 0 { continue }
		work.mark(f, address.base, ty_addr)
		value := if inst.op == .load { id } else { inst.b }
		bits := f.insts[value].bits
		if bits in [8, 16, 32, 64] {
			work.accesses << TypeAccess{ base: address.base, offset: address.offset, stride: address.stride, bits: bits, value: value, write: inst.op == .store }
		}
	}
}

fn type_arithmetic(f &ir.Function, mut work TypeWork) {
	for _ in 0 .. 6 {
		mut changed := false
		for id, i in f.insts {
			if i.op in [.eq, .ne] && i.a >= 0 && f.insts[i.a].bits == 64 && !type_const(f, i.a) && !type_const(f, i.b) {
				fa := work.flags_of(i.a)
				fb := work.flags_of(i.b)
				if fb & ty_pointer != 0 && fa & (ty_pointer | ty_not_ptr | ty_float) == 0 {
					changed = work.mark(f, i.a, ty_ptr | (fb & ty_asserted)) || changed
				}
				if fa & ty_pointer != 0 && fb & (ty_pointer | ty_not_ptr | ty_float) == 0 {
					changed = work.mark(f, i.b, ty_ptr | (fa & ty_asserted)) || changed
				}
				continue
			}
			if i.op !in [.add, .sub, .band] || i.bits != 64 { continue }
			fa := work.flags_of(i.a)
			fb := work.flags_of(i.b)
			fr := work.flags_of(id)
			ca := type_const(f, i.a)
			cb := type_const(f, i.b)
			if i.op == .band {
				if cb {
					changed = work.mark(f, id, fa & (ty_frame | ty_pointer | ty_ptr_likely | ty_asserted)) || changed
				} else if ca {
					changed = work.mark(f, id, fb & (ty_frame | ty_pointer | ty_ptr_likely | ty_asserted)) || changed
				}
			} else if i.op == .add {
				if (fa | fb) & ty_frame != 0 {
					changed = work.mark(f, id, ty_frame) || changed
					continue
				}
				for side in 0 .. 2 {
					x := if side == 0 { i.a } else { i.b }
					y := if side == 0 { i.b } else { i.a }
					fx := if side == 0 { fa } else { fb }
					fy := if side == 0 { fb } else { fa }
					if fy & (ty_pointer | ty_ptr_likely) == 0 {
						changed = work.mark(f, id, (if fx & ty_pointer != 0 {
							ty_ptr
						} else {
							fx & ty_ptr_likely
						}) | (fx & ty_asserted)) || changed
					}
					if (type_const(f, y) || type_index_stride(f, y) != 0 || fy & ty_not_ptr != 0) && fx & (ty_pointer | ty_ptr_likely) == 0 {
						changed = work.mark(f, x, (if fr & ty_pointer != 0 {
							ty_ptr
						} else {
							fr & ty_ptr_likely
						}) | (fr & ty_asserted)) || changed
					}
				}
			} else {
				if fa & ty_frame != 0 {
					changed = work.mark(f, id, ty_frame) || changed
					continue
				}
				if fa & ty_pointer != 0 && fb & ty_pointer != 0 {
					changed = work.mark(f, id, ty_not_ptr) || changed
				} else if fb & (ty_pointer | ty_ptr_likely) == 0 {
					changed = work.mark(f, id, (if fa & ty_pointer != 0 {
						ty_ptr
					} else {
						fa & ty_ptr_likely
					}) | (fa & ty_asserted)) || changed
					if cb && fa & (ty_pointer | ty_ptr_likely) == 0 {
						changed = work.mark(f, i.a, (if fr & ty_pointer != 0 {
							ty_ptr
						} else {
							fr & ty_ptr_likely
						}) | (fr & ty_asserted)) || changed
					}
				}
			}
		}
		if !changed { break }
	}
}

fn type_decide(flags u16, bits int) (ValueType, bool) {
	if flags & ty_frame != 0 || bits == 1 { return ValueType{}, false }
	evidence := if flags & ty_asserted != 0 { Evidence.asserted } else { Evidence.proven }
	pointer := flags & ty_pointer != 0
	pointer_likely := flags & ty_ptr_likely != 0
	float := flags & ty_float != 0
	float_likely := flags & ty_float_likely != 0
	any_pointer := pointer || pointer_likely
	if any_pointer && bits == 64 && !float && flags & ty_not_ptr == 0 {
		return ValueType{ kind: .pointer, evidence: if pointer { evidence } else { .likely } }, false
	}
	if (float || float_likely) && !any_pointer && bits in [32, 64] {
		return ValueType{ kind: .float_, evidence: if float { evidence } else { .likely } }, false
	}
	conflict := any_pointer || float
	if conflict || flags & (ty_signed | ty_unsigned | ty_not_ptr) != 0 {
		return ValueType{ kind: .int_, signed: flags & ty_signed != 0 && flags & ty_unsigned == 0 && !conflict, evidence: evidence }, conflict
	}
	return ValueType{}, false
}

fn type_of_value(f &ir.Function, mut work TypeWork, value int) ValueType {
	if value < 0 || value >= f.insts.len || type_const(f, value) { return ValueType{} }
	root := work.root(value)
	mut vt, _ := type_decide(work.flags[root], f.insts[value].bits)
	if vt.kind == .pointer { vt.pointee = work.views[root] }
	return vt
}

// analyze_types attaches evidence to stable SSA value IDs. Guesses are metadata:
// neither the instruction graph nor the sound read/write contract is narrowed.
pub fn analyze_types(f &ir.Function, frame &FrameInfo, iface &FunctionInterface, interface_ctx &InterfaceContext, ctx &TypeContext, mut contract FunctionContract) !TypeFacts {
	if f.form != .ssa { return error('type analysis requires SSA form') }
	_ = frame
	mut work := TypeWork{ parent: []int{len: f.insts.len, init: index}, flags: []u16{len: f.insts.len}, used: []bool{len: f.insts.len}, entry: []int{len: ir.register_count, init: -1}, views: []int{len: f.insts.len, init: -1} }
	mut out := TypeFacts{}
	contract.types = TypeShape{}
	for id, inst in f.insts {
		if inst.op == .entry_reg && inst.reg >= 0 && inst.reg < work.entry.len {
			work.entry[inst.reg] = id
		}
	}
	if ctx.disabled {
		type_virtual_calls(f, iface, mut work, mut out)
		return out
	}
	type_copies(f, ctx, iface, mut work)
	type_ops(f, mut work)
	type_call_evidence(f, ctx, interface_ctx, iface, mut work)
	type_own_evidence(f, ctx, interface_ctx, iface, mut work)
	type_memory(f, mut work)
	type_arithmetic(f, mut work)
	out.stats.field_rounds = type_unify_fields(f, mut work)
	type_virtual_calls(f, iface, mut work, mut out)
	type_views(f, ctx, mut work, mut out)
	type_virtual_classes(f, mut work, mut out)
	type_outputs(f, iface, mut work, mut out)
	type_flow_result(ctx, mut work, mut out)
	type_call_kinds(f, iface, mut work, mut out)
	type_shape(f, iface, &out, mut contract)
	out.first_role = type_first_role(f, iface, &out)
	type_links(f, iface, mut work, mut out)
	type_passes(f, ctx, iface, mut work, mut out)
	type_record_flow(f, ctx, iface, mut work, mut out, mut contract.types)
	return out
}
