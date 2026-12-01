// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Parameter lists, va_start detection and shape encoding from interface/present.rs.
module analysis

import ir

fn stack_offset(frame &FrameInfo, value int) ?i64 {
	if value < 0 || value >= frame.addresses.len { return none }
	a := frame.addresses[value]
	if a.kind != .frame || a.base != 0 { return none }
	return a.offset
}

fn variadic_start(f &ir.Function, frame &FrameInfo) (bool, int, i64) {
	// The x86 contiguous register-save-area heuristic is not an AAPCS64 va_list.
	if f.abi.is_arm64() { return false, 0, 0 }
	ints := ir.argument_registers(f.abi)
	mut stored := []i64{len: ints.len, init: i64(9223372036854775807)}
	mut vecs := []i64{len: 8, init: i64(9223372036854775807)}
	for i in f.insts {
		if i.op != .store { continue }
		value := resolved(f, i.b)
		if value < 0 || f.insts[value].op != .entry_reg { continue }
		off := stack_offset(frame, resolved(f, i.a)) or { continue }
		slot := argument_slot(f.abi, f.insts[value].reg)
		if slot >= 0 && slot < ints.len {
			stored[slot] = off
		} else if slot >= ints.len && slot < ints.len + 8 {
			vecs[slot - ints.len] = off
		}
	}
	if stored[ints.len - 1] == i64(9223372036854775807) { return false, 0, 0 }
	last := stored[ints.len - 1]
	mut start := ints.len - 1
	for start > 0 && stored[start - 1] == last - 8 * (ints.len - start) { start-- }
	base := last - 8 * (ints.len - 1)
	if f.abi == .win64 && base != 8 { return false, 0, 0 }
	mut vector_area := true
	for pos in 0 .. 8 { if vecs[pos] != base + 8 * ints.len + 16 * pos { vector_area = false } }
	mut incoming_address := false
	mut area_address := false
	mut va_first := i64(9223372036854775807)
	for id, i in f.insts {
		if i.op in [.nop, .set_reg] { continue }
		for pos, value in f.value_operands(id) {
			if i.op == .load || (i.op == .store && pos == 0) { continue }
			off := stack_offset(frame, resolved(f, value)) or { continue }
			if off >= 8 && off % 8 == 0 { incoming_address = true }
			if off == base || off == base + 8 * start { area_address = true }
			if off >= base + 8 * start && off < base + 8 * ints.len && (off - base) % 8 == 0 && off < va_first {
				va_first = off
			}
		}
	}
	if f.abi == .sysv { return (vector_area || incoming_address) && area_address, start, base }
	if va_first == i64(9223372036854775807) { return false, 0, 0 }
	for i in f.insts {
		if i.op == .load {
			if off := stack_offset(frame, resolved(f, i.a)) {
				if off >= va_first && off < base + 8 * ints.len { return false, 0, 0 }
			}
		}
	}
	return true, int((va_first - base) / 8), base
}

fn saves_variadic_argument(f &ir.Function, frame &FrameInfo, id int, base i64) bool {
	i := f.insts[id]
	if i.op != .store { return false }
	value := resolved(f, i.b)
	if value < 0 || f.insts[value].op != .entry_reg || argument_slot(f.abi, f.insts[value].reg) < 0 {
		return false
	}
	off := stack_offset(frame, resolved(f, i.a)) or { return false }
	return off >= base && off < base + if f.abi == .win64 { 32 } else { 176 }
}

fn guarded_vector_saves(f &ir.Function, cfg &ir.Cfg) bool {
	mut found := false
	for block in cfg.order {
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if i.op in [.nop, .set_reg] { continue }
			for value in f.value_operands(id) {
				v := resolved(f, value)
				if v < 0 || f.insts[v].op != .entry_reg || !ir.is_vector_register(f.insts[v].reg) || argument_slot(f.abi, f.insts[v].reg) < 0 {
					continue
				}
				found = true
				if i.op != .store || resolved(f, i.b) != v || cfg.predecessors[block].len != 1 {
					return false
				}
				t := f.blocks[cfg.predecessors[block][0]].term
				if t.kind != .branch || t.target == t.other { return false }
				condition := resolved(f, t.cond)
				if condition < 0 { return false }
				c := f.insts[condition]
				if c.op !in [.eq, .ne] { return false }
				zero := constant(f, c.b) or { return false }
				if zero != 0 { return false }
				a := f.insts[resolved(f, c.a)]
				if a.bits != 8 || !(a.op == .trunc || (a.op == .extract && a.imm == 0)) {
					return false
				}
				entry := f.insts[resolved(f, a.a)]
				if entry.op != .entry_reg || entry.reg != 0 { return false }
				if (c.op == .ne && t.target != block) || (c.op == .eq && t.other != block) {
					return false
				}
			}
		}
	}
	return found
}

fn record_entry_bits(f &ir.Function, marks &Relevance, mut bits []u64) {
	for id, i in f.insts {
		if i.op != .entry_reg { continue }
		slot := argument_slot(f.abi, i.reg)
		if slot >= 0 && slot < bits.len { bits[slot] |= marks.masks[id] }
	}
}

fn params_extra(f &ir.Function, reads RegisterSet, mut out FunctionInterface) {
	if out.variadic { return }
	mut extra := RegisterSet{}
	for reg in ir.candidate_argument_registers(f.abi) {
		if reads.contains(reg) { extra.insert(reg) }
	}
	for p in out.params { if p.loc.kind == .register { extra.remove(p.loc.reg) } }
	out.params_extra = extra
	mut found := RegisterSet{}
	for call in out.calls {
		for reg in extra.registers() {
			value := resolved(f, call_snapshot(f, call.call, call.block, reg))
			if value >= 0 && f.insts[value].op == .entry_reg && f.insts[value].reg == reg {
				found.insert(reg)
				out.params_extra_why |= if call.tail {
					u8(4)
				} else if call.target == 0 {
					u8(1)
				} else {
					u8(2)
				}
			}
		}
	}
	for block in f.blocks {
		if block.term.kind in [.indirect_jump, .invalid] { out.params_extra_why |= 8 }
	}
	if !extra.difference(found).empty() { out.params_extra_why |= 16 }
}

fn add_arm64_stack_parameter(mut params []Parameter, offset i64, bytes int) {
	for part := 0; part < bytes; part += 8 {
		location := offset + part
		bits := (if bytes - part < 8 { bytes - part } else { 8 }) * 8
		mut found := false
		for index in 0 .. params.len {
			if params[index].loc.offset == location {
				if bits > params[index].bits { params[index].bits = bits }
				found = true
				break
			}
		}
		if !found {
			params << Parameter{ loc: Location{ kind: .stack, offset: location }, bits: bits, used: true }
		}
	}
}

fn presented_parameters(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, frame &FrameInfo, marks &Relevance, entry_bits &[]u64, forwarded RegisterSet, positioned RegisterSet, reads RegisterSet, mut out FunctionInterface) {
	ints := ir.argument_registers(f.abi).len
	mut used := u16(0)
	mut likely := u16(0)
	mut maybe := u16(0)
	for id, i in f.insts {
		if i.op != .entry_reg { continue }
		slot := argument_slot(f.abi, i.reg)
		if slot < 0 || slot >= 16 { continue }
		if marks.marked(id, relevant_semantic) || marks.marked(id, relevant_result) {
			used |= u16(1) << slot
		} else if marks.marked(id, relevant_likely) || positioned.contains(i.reg) {
			used |= u16(1) << slot
			likely |= u16(1) << slot
		} else if forwarded.contains(i.reg) {
			maybe |= u16(1) << slot
		}
	}
	used |= ctx.extra_params
	likely |= ctx.extra_params
	variadic, start, _ := variadic_start(f, frame)
	if variadic {
		for slot in start .. ints {
			used &= ~(u16(1) << slot)
			likely &= ~(u16(1) << slot)
			maybe &= ~(u16(1) << slot)
		}
		out.variadic = true
		out.al_guarded = f.abi == .sysv && guarded_vector_saves(f, cfg)
	}
	mut shape := ParamShape{}
	if f.abi == .win64 {
		mut top := false
		mut proven := false
		for pos := ints - 1; pos >= 0; pos-- {
			integer := used & (u16(1) << pos) != 0
			vector := used & (u16(1) << (ints + pos)) != 0
			slot := if vector && !integer { ints + pos } else { pos }
			if integer || vector {
				top = true
				proven = proven || likely & (u16(1) << slot) == 0
			}
			if top {
				shape.present |= u16(1) << slot
				if !proven { shape.likely |= u16(1) << slot }
			}
		}
	} else {
		for sequence in 0 .. 2 {
			lo := if sequence == 0 { 0 } else { ints }
			hi := if sequence == 0 { ints } else { ints + 8 }
			mut top := false
			mut proven := false
			for slot := hi - 1; slot >= lo; slot-- {
				if used & (u16(1) << slot) != 0 {
					top = true
					proven = proven || likely & (u16(1) << slot) == 0
				}
				if top {
					shape.present |= u16(1) << slot
					if !proven { shape.likely |= u16(1) << slot }
				}
			}
		}
	}
	first := ir.stack_argument_offset(f.abi)
	mut stack_top := i64(-1)
	mut arm_stack := []Parameter{}
	for input in frame.inputs {
		if input.area == .incoming && input.offset >= first {
			last := (input.offset + input.size - 1 - first) / 8
			if last > stack_top { stack_top = last }
			if f.abi.is_arm64() {
				add_arm64_stack_parameter(mut arm_stack, input.offset, input.size)
			}
		}
	}
	for call in out.calls {
		if !call.tail { continue }
		for pos in call.args_start .. call.args_start + call.args_len {
			a := &out.args[pos]
			if a.value < 0 && a.has_slot && !a.unread && a.slot_offset >= first && (f.abi.is_arm64() || (a.slot_offset - first) % 8 == 0) {
				last := (a.slot_offset - first) / 8
				if last < 32 && last > stack_top { stack_top = last }
				if f.abi.is_arm64() {
					add_arm64_stack_parameter(mut arm_stack, a.slot_offset, if a.slot_size > 0 {
						a.slot_size
					} else {
						8
					})
				}
			}
		}
	}
	if !variadic && stack_top >= 0 {
		for slot in 0 .. ints {
			if f.abi != .win64 || shape.present & (u16(1) << (ints + slot)) == 0 {
				shape.present |= u16(1) << slot
			}
		}
	}
	for slot in shape.ordered(f.abi) {
		mut top := 0
		for bit in 0 .. 64 { if (*entry_bits)[slot] >> bit != 0 { top = bit + 1 } }
		bits := if top == 0 {
			64
		} else if slot >= ints && top <= 32 {
			32
		} else {
			round_width(top)
		}
		out.params << Parameter{
			loc:      Location{ reg: slot_register(f.abi, slot) }
			bits:     bits
			class:    if slot >= ints {
				.float_
			} else {
				.int_
			}
			evidence: if shape.likely & (u16(1) << slot) != 0 { .likely } else { .proven }
			used:     used & (u16(1) << slot) != 0
		}
	}
	if !variadic {
		if f.abi.is_arm64() {
			arm_stack.sort(a.loc.offset < b.loc.offset)
			if arm_stack.len > 32 {
				out.notes << 'ARM stack parameter presentation is limited to 32 exact locations'
			}
			for index in 0 .. if arm_stack.len > 32 { 32 } else { arm_stack.len } {
				out.params << arm_stack[index].clone()
			}
		} else {
			for slot := i64(0); slot <= stack_top && slot < 256; slot++ {
				off := first + slot * 8
				mut extent := 0
				for input in frame.inputs {
					if input.offset < off + 8 && input.offset + input.size > off {
						end := input.offset + input.size
						bytes := int(if end < off + 8 { end - off } else { i64(8) })
						if bytes > extent { extent = bytes }
					}
				}
				out.params << Parameter{
					loc:  Location{ kind: .stack, offset: off }
					bits: if extent > 0 {
						round_width(extent * 8)
					} else {
						64
					}
					used: extent > 0
				}
			}
		}
	}
	out.params_evidence = if shape.likely != 0 || maybe & ~shape.present != 0 {
		.likely
	} else {
		.proven
	}
	if ctx.has_own {
		mut declared := u16(0)
		for p in ctx.own.params {
			if p.loc.kind == .register {
				slot := argument_slot(f.abi, p.loc.reg)
				if slot >= 0 { declared |= u16(1) << slot }
			}
		}
		if !ctx.own.asserted && !ctx.own.variadic && used & ~declared != 0 {
			out.notes << 'body reads an argument register its prototype does not declare: prototype not used'
		} else {
			out.params.clear()
			for p in ctx.own.params {
				out.params << Parameter{
					loc:      p.loc
					bits:     p.bits
					class:    p.class
					evidence: if ctx.own.asserted {
						.asserted
					} else {
						ctx.own.evidence
					}
					used:     true
					name:     p.name.clone()
				}
			}
			out.variadic = ctx.own.variadic
			out.params_evidence = if ctx.own.asserted { .asserted } else { ctx.own.evidence }
		}
	}
	params_extra(f, reads, mut out)
}

fn parameter_shape(f &ir.Function, frame &FrameInfo, out &FunctionInterface) ParamShape {
	mut shape := ParamShape{ variadic: out.variadic, al_guarded: out.al_guarded, stack_exact: f.abi.is_arm64() }
	for reg in out.params_extra.registers() {
		slot := argument_slot(f.abi, reg)
		if slot >= 0 { shape.extra |= u16(1) << slot }
	}
	first := ir.stack_argument_offset(f.abi)
	for p in out.params {
		if p.loc.kind == .stack {
			if shape.stack_exact {
				if shape.stack_slots < 32 {
					shape.stack_offsets[shape.stack_slots] = p.loc.offset
					shape.stack_bits[shape.stack_slots] = u16(if p.bits > 0 { p.bits } else { 64 })
					shape.stack_slots++
				}
				continue
			}
			slot := (p.loc.offset - first) / 8 + 1
			if slot > i64(shape.stack_slots) && slot <= 255 { shape.stack_slots = u8(slot) }
			continue
		}
		slot := argument_slot(f.abi, p.loc.reg)
		if slot < 0 { continue }
		shape.present |= u16(1) << slot
		if p.evidence == .likely { shape.likely |= u16(1) << slot }
		if p.bits <= 32 { shape.narrow |= u16(1) << slot }
		if p.class == .float_ && p.bits == 64 { shape.double |= u16(1) << slot }
		if !p.used { shape.unused |= u16(1) << slot }
		if p.class == .int_ {
			shape.int_widths |= width_code(ir.width_mask(p.bits), false) << (2 * slot)
		}
	}
	for slot in 0 .. int(shape.stack_slots) {
		if slot >= 32 { break }
		lo := shape.stack_offset(f.abi, slot)
		hi := lo + (shape.stack_width(slot) + 7) / 8
		mut read := false
		for input in frame.inputs {
			if input.offset < hi && input.offset + input.size > lo {
				read = true
				break
			}
		}
		if !read { shape.stack_unread |= u32(1) << slot }
	}
	return shape
}
