// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-emit/print/expr.rs: class vptrs, virtual calls and method receiver casts.
module ir

// A declared vtable pointer member, including a secondary base subobject.
pub struct PresentedVptr implements IClone {
pub:
	offset u32
	member string
	table  string
	slots  []string
}

// Virtual dispatch evidence is presentation-only. `resolved` is set only when
// analysis proves the address point stored into the receiver and the loader
// verifies the read-only slot. A direct method may carry only `this_type`.
pub struct PresentedVcall implements IClone {
pub mut:
	virtual_      bool
	slot          u32
	resolved      u64
	resolved_name string
	table         string
	slot_name     string
	object        int = -1
	object_type   string
	vptr_member   string
	vptr_offset   i64
	this_type     string
}

pub struct PresentedCallee implements IClone {
pub:
	text     string
	resolved bool
}

struct VtableAddress {
	base   int
	offset u64
}

struct VptrLocation {
	base      int
	structure int
	vptr      int
}

fn vtable_identifier(name &string) bool {
	if name.len == 0 || (!(*name)[0].is_letter() && (*name)[0] != `_`) { return false }
	for b in *name { if !b.is_alnum() && b != `_` { return false } }
	return true
}

fn vtable_member_path(name &string) bool {
	if name.len == 0 { return false }
	parts := name.split('.')
	for part in parts { if !vtable_identifier(&part) { return false } }
	return true
}

fn vtable_value(f &Function, value int) int {
	mut at := value
	for _ in 0 .. 16 {
		if at < 0 || at >= f.insts.len || f.insts[at].bits != 64 { return -1 }
		i := f.insts[at]
		if i.op in [.copy, .zext, .trunc] && i.a >= 0 && i.a < f.insts.len && f.insts[i.a].bits == 64 {
			at = i.a
			continue
		}
		return at
	}
	return -1
}

// Byte arithmetic here is modulo 2^64, like the lifted address computation.
// The final range checks keep negative and overflowing offsets out of layouts.
fn vtable_address(f &Function, value int) ?VtableAddress {
	mut at := value
	mut offset := u64(0)
	for _ in 0 .. 16 {
		at = vtable_value(f, at)
		if at < 0 { return none }
		i := f.insts[at]
		if i.op in [.add, .sub] && i.b >= 0 && f.insts[i.b].op == .constant {
			if i.op == .add { offset += f.insts[i.b].imm } else { offset -= f.insts[i.b].imm }
			at = i.a
			continue
		}
		if i.op == .add && i.a >= 0 && f.insts[i.a].op == .constant {
			offset += f.insts[i.a].imm
			at = i.b
			continue
		}
		return VtableAddress{ base: at, offset: offset }
	}
	return none
}

fn presented_vptr_at(f &Function, address int, presentation &Presentation) ?VptrLocation {
	part := vtable_address(f, address)?
	if part.offset > 0xffffffff { return none }
	hint := presentation.value_types[part.base] or { return none }
	if hint.kind != .pointer || hint.structure < 0 || hint.structure >= presentation.structures.len {
		return none
	}
	record := &presentation.structures[hint.structure]
	if !vtable_identifier(&record.name) { return none }
	for index, vptr in record.vptrs {
		if vptr.offset == part.offset && vtable_member_path(&vptr.member) && vtable_identifier(&vptr.table) {
			return VptrLocation{ base: part.base, structure: hint.structure, vptr: index }
		}
	}
	return none
}

fn vtable_slot_parts(f &Function, address int) ?VtableAddress {
	part := vtable_address(f, address)?
	if part.offset % 8 != 0 || part.offset >= u64(8 << 14) { return none }
	return part
}

fn vtable_slot_name(vptr &PresentedVptr, slot u32) ?string {
	if slot >= u32(vptr.slots.len) { return none }
	name := &vptr.slots[int(slot)]
	if !vtable_identifier(name) { return none }
	return name.clone()
}

fn vtable_member_expression(f &Function, location VptrLocation, inline_value &[]bool, presentation &Presentation) string {
	record := &presentation.structures[location.structure]
	vptr := &record.vptrs[location.vptr]
	value := expression(f, location.base, inline_value, 0, presentation)
	return '((struct ${record.name} *)(uintptr_t)(${value}))->${vptr.member}'
}

// A cached vptr stays cached: printing a slot never reloads the object's vptr
// unless that load is explicitly part of the inlined expression.
fn vtable_slot_expression(f &Function, address int, inline_value &[]bool, presentation &Presentation) ?string {
	part := vtable_slot_parts(f, address)?
	load := f.insts[part.base]
	if load.op != .load || load.bits != 64 { return none }
	location := presented_vptr_at(f, load.a, presentation)?
	vptr := &presentation.structures[location.structure].vptrs[location.vptr]
	slot := vtable_slot_name(vptr, u32(part.offset / 8))?
	if part.base < inline_value.len && inline_value[part.base] {
		member := vtable_member_expression(f, location, inline_value, presentation)
		return '${member}->${slot}'
	}
	value := expression(f, part.base, inline_value, 0, presentation)
	return '((struct ${vptr.table} *)(uintptr_t)(${value}))->${slot}'
}

// A 64-bit load is printed through declared pointer members at the original
// load statement. The result remains raw bits to preserve the IR interface.
fn presented_vtable_read(f &Function, address int, inline_value &[]bool, presentation &Presentation) ?string {
	if slot := vtable_slot_expression(f, address, inline_value, presentation) {
		return '(uint64_t)(uintptr_t)(${slot})'
	}
	location := presented_vptr_at(f, address, presentation)?
	member := vtable_member_expression(f, location, inline_value, presentation)
	return '(uint64_t)(uintptr_t)(${member})'
}

fn presented_callee(f &Function, key int, target int, inline_value &[]bool, presentation &Presentation) ?PresentedCallee {
	if key !in presentation.vcalls { return none }
	fact := presentation.vcalls[key].clone()
	if !fact.virtual_ { return none }
	if fact.resolved != 0 {
		name := if vtable_identifier(&fact.resolved_name) {
			fact.resolved_name.clone()
		} else {
			'sub_${fact.resolved:x}'
		}
		return PresentedCallee{ text: name, resolved: true }
	}
	load_id := vtable_value(f, target)
	if load_id < 0 || f.insts[load_id].op != .load || target < 0 || target >= inline_value.len {
		return none
	}
	part := vtable_slot_parts(f, f.insts[load_id].a)?
	if part.offset / 8 != u64(fact.slot) { return none }
	if !inline_value[target] || !inline_value[load_id] {
		value := expression(f, target, inline_value, 0, presentation)
		mark := if vtable_identifier(&fact.table) && vtable_identifier(&fact.slot_name) {
			' /* ${fact.table}::${fact.slot_name} */'
		} else {
			' /* virtual slot ${fact.slot} */'
		}
		return PresentedCallee{ text: '((uint64_t (*)())(uintptr_t)(${value}))${mark}' }
	}
	if member := vtable_slot_expression(f, f.insts[load_id].a, inline_value, presentation) {
		return PresentedCallee{ text: member }
	}
	if vtable_identifier(&fact.table) && vtable_identifier(&fact.slot_name) {
		value := expression(f, part.base, inline_value, 0, presentation)
		return PresentedCallee{ text: '((struct ${fact.table} *)(uintptr_t)(${value}))->${fact.slot_name}' }
	}
	if f.insts[part.base].op == .load && part.base < inline_value.len && inline_value[part.base] {
		object := expression(f, f.insts[part.base].a, inline_value, 0, presentation)
		return PresentedCallee{ text: 'VCALL(${object}, ${fact.slot})' }
	}
	value := expression(f, part.base, inline_value, 0, presentation)
	return PresentedCallee{ text: 'VTCALL(${value}, ${fact.slot})' }
}

fn presented_receiver(f &Function, key int, call &PresentedCall, inline_value &[]bool, presentation &Presentation) ?string {
	if key !in presentation.vcalls || call.args.len == 0 { return none }
	fact := presentation.vcalls[key].clone()
	if !vtable_identifier(&fact.this_type) { return none }
	arg := &call.args[0]
	if arg.unread || arg.reg != argument_registers(f.abi)[0] || arg.value < 0 || arg.value >= f.insts.len || f.insts[arg.value].bits != 64 || (arg.bits != 0 && arg.bits != 64) {
		return none
	}
	// Explicit project declarations retain their own spelling.
	if arg.typ.spelling.len > 0 || (arg.typ.kind == .pointer && arg.typ.name == fact.this_type) {
		return none
	}
	value := expression(f, arg.value, inline_value, 0, presentation)
	return '(struct ${fact.this_type} *)(uintptr_t)(${value})'
}

fn shown_call_arguments(f &Function, key int, call &PresentedCall, inline_value &[]bool, presentation &Presentation) []string {
	mut values := shown_arguments(f, call, inline_value, presentation)
	if cast := presented_receiver(f, key, call, inline_value, presentation) {
		if values.len > 0 { values[0] = cast }
	}
	return values
}

pub fn virtual_call_prelude() string {
	return '#ifndef VTCALL\n#define VTCALL(vtable, slot) ((uint64_t (*)())(uintptr_t)__load64((uint64_t)(uintptr_t)(vtable) + UINT64_C(8) * (slot)))\n#endif\n#ifndef VCALL\n#define VCALL(object, slot) VTCALL(__load64((uint64_t)(uintptr_t)(object)), slot)\n#endif\n'
}

struct VtableSink {
	key      int
	position int
}

// This only changes expression placement. A load must have one printed use,
// flow through already-inlined pure values to its virtual call in the same
// block, and cross no memory effect or possibly trapping operation. The two
// dependent vtable loads retain their order when printed as p->vt->member.
fn inline_virtual_loads(f &Function, shown &Presentation, mut inlined []bool) {
	if shown.vcalls.len == 0 || inlined.len != f.insts.len { return }
	mut users := [][]int{len: f.insts.len}
	for id, inst in f.insts {
		if inst.op == .nop { continue }
		operands := presented_operands(f, id, shown)
		for operand in operands { if operand >= 0 && operand < users.len { users[operand] << id } }
	}
	mut positions := []int{len: f.insts.len, init: -1}
	mut blocks := []int{len: f.insts.len, init: -1}
	for bid, block in f.blocks {
		for pos, id in block.instructions {
			positions[id] = pos
			blocks[id] = bid
		}
		key := -1 - bid
		if block.term.cond >= 0 { users[block.term.cond] << key }
		if block.term.value >= 0 { users[block.term.value] << key }
		if block.term.kind == .tail_call && block.term.site >= 0 && block.term.site < f.calls.len {
			site := &f.calls[block.term.site]
			if block.term.value < 0 && site.indirect >= 0 { users[site.indirect] << key }
			if call := shown.calls[key] {
				for arg in call.args {
					if !arg.unread && arg.value >= 0 && arg.value < users.len {
						users[arg.value] << key
					}
				}
			} else {
				for value in site.args {
					if value >= 0 && value < users.len { users[value] << key }
				}
			}
		} else if block.term.kind == .ret {
			for value in block.register_out {
				if value >= 0 && value < users.len { users[value] << key }
			}
		}
	}
	mut candidates := []bool{len: f.insts.len}
	for key, fact in shown.vcalls {
		if !fact.virtual_ || fact.resolved != 0 { continue }
		mut target := -1
		if key >= 0 && key < f.insts.len && f.insts[key].op == .call {
			target = f.calls[int(f.insts[key].imm)].indirect
		} else if key < 0 && -1 - key < f.blocks.len {
			target = f.blocks[-1 - key].term.value
		}
		load := vtable_value(f, target)
		if load < 0 || f.insts[load].op != .load { continue }
		part := vtable_slot_parts(f, f.insts[load].a) or { continue }
		if part.offset / 8 != u64(fact.slot) { continue }
		candidates[load] = true
		if f.insts[part.base].op == .load { candidates[part.base] = true }
	}
	// Consumers precede their dependent loads in this backwards walk, even when
	// insertion made the instruction arena IDs differ from execution order.
	for bid, block in f.blocks {
		mut pos := block.instructions.len
		for pos > 0 {
			pos--
			id := block.instructions[pos]
			if !candidates[id] || inlined[id] || id in shown.stack_inputs || id in shown.frame_values
				|| id in shown.value_names {
				continue
			}
			sink := vtable_inline_sink(f, shown, &users, &positions, &blocks, &inlined, id, bid) or { continue }
			if sink.position <= pos { continue }
			mut safe := true
			for between in pos + 1 .. sink.position {
				other := block.instructions[between]
				op := f.insts[other].op
				if op == .load && candidates[other] && inlined[other] { continue }
				if op in [.store, .call, .unknown, .intrinsic, .trap_if] || op.may_trap() {
					safe = false
					break
				}
			}
			if safe { inlined[id] = true }
		}
	}
}

fn vtable_inline_sink(f &Function, shown &Presentation, users &[][]int, positions &[]int, blocks &[]int, inlined &[]bool, value int, block int) ?VtableSink {
	mut current := value
	for _ in 0 .. 32 {
		if current < 0 || current >= users.len || users[current].len != 1 { return none }
		user := users[current][0]
		if user < 0 {
			if -1 - user != block || f.blocks[block].term.kind != .tail_call || user !in shown.vcalls {
				return none
			}
			if !shown.vcalls[user].virtual_ || shown.vcalls[user].resolved != 0 { return none }
			return VtableSink{ key: user, position: f.blocks[block].instructions.len }
		}
		if user >= f.insts.len || blocks[user] != block || positions[user] <= positions[current] {
			return none
		}
		op := f.insts[user].op
		if op == .call {
			if user !in shown.vcalls || !shown.vcalls[user].virtual_ || shown.vcalls[user].resolved != 0 {
				return none
			}
			return VtableSink{ key: user, position: positions[user] }
		}
		if !inlined[user] || (op != .load && (!op.is_pure() || op.may_trap())) { return none }
		current = user
	}
	return none
}
