// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Stack-protector recognition from fd-analysis/src/stack/canary.rs. Removal is
// all-or-nothing for the slot and requires an image-bound guard/check identity.
module analysis

import ir

struct CanaryValue {
	source int = -1
	inner  int = -1
	mask   int = -1
	class  FrameValue
}

fn unmask_canary(f &ir.Function, values &[]FrameValue, value int) CanaryValue {
	id := resolved(f, value)
	if id < 0 { return CanaryValue{} }
	i := f.insts[id]
	if i.op == .bxor {
		for side in 0 .. 2 {
			a := if side == 0 { i.a } else { i.b }
			b := if side == 0 { i.b } else { i.a }
			class := frame_class(values, b)
			if class.kind == .frame {
				return CanaryValue{ inner: resolved(f, a), mask: id, class: class }
			}
		}
	}
	return CanaryValue{ inner: id }
}

fn canary_source(f &ir.Function, context &StackContext, value int) int {
	id := resolved(f, value)
	if id < 0 || f.insts[id].op != .load || f.insts[id].bits != 64 { return -1 }
	address := resolved(f, f.insts[id].a)
	if address < 0 { return -1 }
	for index, source in context.canary_sources {
		if source.kind == .global {
			if c := constant(f, address) {
				if c == source.address { return index }
			}
		} else if source.kind == .indirect {
			if f.insts[address].op == .load && f.insts[address].bits == 64 {
				if c := constant(f, f.insts[address].a) {
					if c == source.address { return index }
				}
			}
		} else if f.insts[address].op == .add {
			for side in 0 .. 2 {
				r := resolved(f, if side == 0 { f.insts[address].a } else { f.insts[address].b })
				c := if side == 0 { f.insts[address].b } else { f.insts[address].a }
				if r >= 0 && f.insts[r].op == .entry_reg && f.insts[r].reg == source.base_register {
					if offset := constant(f, c) {
						if offset == source.address { return index }
					}
				}
			}
		}
	}
	return -1
}

fn canary_fail_block(f &ir.Function, context &StackContext, block int) bool {
	if block < 0 || block >= f.blocks.len || f.blocks[block].term.kind !in [
		.unreachable,
		.trap,
		.invalid,
	] {
		return false
	}
	mut called := false
	for id in f.blocks[block].instructions {
		i := f.insts[id]
		if i.op in [.nop, .phi, .entry_reg, .get_reg, .set_reg] { continue }
		if i.op == .call && !called && f.calls[int(i.imm)].target in context.canary_checks {
			called = true
		} else if !i.op.is_pure() || called {
			return false
		}
	}
	return called
}

struct CanaryCheck {
	block     int
	pass      int
	load      int
	condition int
	call      int = -1
}

fn entry_canary(mut f ir.Function, source CanarySource, masked bool, mask i64) int {
	mut address := -1
	if source.kind == .tls {
		base := f.prepend(f.entry, ir.Inst{ op: .entry_reg, bits: 64, reg: source.base_register })
		offset := f.insert_after(base, ir.Inst{ op: .constant, bits: 64, imm: source.address })
		address = f.insert_after(offset, ir.Inst{ op: .add, bits: 64, a: base, b: offset })
	} else {
		address = f.prepend(f.entry, ir.Inst{ op: .constant, bits: 64, imm: source.address })
	}
	if source.kind == .indirect {
		address = f.insert_after(address, ir.Inst{ op: .load, bits: 64, a: address })
	}
	mut value := f.insert_after(address, ir.Inst{ op: .load, bits: 64, a: address })
	if masked {
		sp := f.prepend(f.entry, ir.Inst{ op: .entry_reg, bits: 64, reg: ir.stack_register(f.abi) })
		offset := f.insert_after(value, ir.Inst{ op: .constant, bits: 64, imm: u64(mask) })
		frame := f.insert_after(offset, ir.Inst{ op: .add, bits: 64, a: sp, b: offset })
		value = f.insert_after(frame, ir.Inst{ op: .bxor, bits: 64, a: value, b: frame })
	}
	return value
}

fn remove_frame_canary(mut f ir.Function, context &StackContext, values &[]FrameValue, scan &FrameScan) Canary {
	if !context.remove_canaries || context.canary_sources.len == 0 || context.canary_checks.len == 0 {
		return Canary{}
	}
	initial_cfg := ir.control_flow(&f)
	if initial_cfg.predecessors[f.entry].len > 0 { return Canary{} }
	for slot in scan.slots {
		if slot.base != 0 || slot.hi - slot.lo != 8 || slot.stores == 0 || slot.loads == 0 {
			continue
		}
		mut source := -1
		mut mask := FrameValue{}
		mut masked := false
		mut valid := true
		mut loads := []int{}
		for pos in slot.first .. slot.first + slot.len {
			access := scan.accesses[scan.order[pos]]
			if access.size != 8 || access.lo != slot.lo {
				valid = false
				break
			}
			if !access.store {
				loads << access.inst
				continue
			}
			value := unmask_canary(f, values, f.insts[access.inst].b)
			found := canary_source(f, context, value.inner)
			if found < 0 || (source >= 0 && (source != found || mask != value.class || masked != (value.mask >= 0))) {
				valid = false
				break
			}
			if value.mask >= 0 && (value.class.kind != .frame || value.class.base != 0) {
				valid = false
				break
			}
			source = found
			mask = value.class
			masked = value.mask >= 0
		}
		if !valid || source < 0 { continue }
		for escape in scan.escapes {
			if escape.designates && escape.bounded && escape.lo < slot.hi && escape.hi >= slot.lo {
				if escape.inst < 0 || unmask_canary(f, values, escape.inst).mask < 0 {
					valid = false
					break
				}
			}
		}
		if !valid { continue }
		mut checks := []CanaryCheck{}
		uses := f.value_uses()
		first_arg := ir.argument_registers(f.abi)[0]
		for id, inst in f.insts {
			if inst.op != .call { continue }
			site := &f.calls[int(inst.imm)]
			if site.no_return || site.target !in context.canary_checks { continue }
			mut argument := -1
			for pos, reg in site.arg_regs {
				if reg == first_arg {
					argument = resolved(f, site.args[pos])
					break
				}
			}
			if argument < 0 || uses[argument].len != 1 { continue }
			value := unmask_canary(f, values, argument)
			if value.inner !in loads || value.class != mask || (value.mask >= 0) != masked {
				continue
			}
			if value.mask >= 0 && uses[value.inner].len != 1 { continue }
			mut unused := uses[id].len == 0
			for projection, data in f.insts {
				if data.op == .get_reg && data.imm == u64(id + 1) && uses[projection].len > 0 {
					unused = false
				}
			}
			if !unused {
				valid = false
				break
			}
			checks << CanaryCheck{ block: f.instruction_block(id), pass: -1, load: value.inner, condition: argument, call: id }
		}
		if !valid { continue }
		for block, data in f.blocks {
			if data.term.kind != .branch { continue }
			condition := resolved(f, data.term.cond)
			if condition < 0 || f.insts[condition].op !in [.eq, .ne] { continue }
			comparison := f.insts[condition]
			mut left := comparison.a
			mut right := comparison.b
			// Common lowering of SUB/XOR followed by a zero test.
			if zero := constant(f, right) {
				candidate := resolved(f, left)
				if zero == 0 && candidate >= 0 && f.insts[candidate].op in [.sub, .bxor] {
					left = f.insts[candidate].a
					right = f.insts[candidate].b
				}
			}
			for side in 0 .. 2 {
				a := if side == 0 { left } else { right }
				b := if side == 0 { right } else { left }
				value := unmask_canary(f, values, a)
				if value.inner !in loads || value.class != mask || (value.mask >= 0) != masked || canary_source(f, context, b) != source {
					continue
				}
				fail := if comparison.op == .ne { data.term.target } else { data.term.other }
				pass := if comparison.op == .ne { data.term.other } else { data.term.target }
				if !canary_fail_block(f, context, fail) { continue }
				checks << CanaryCheck{ block: block, pass: pass, load: value.inner, condition: condition }
				break
			}
		}
		if checks.len != loads.len || checks.len == 0 { continue }
		mut checked := map[int]bool{}
		for check in checks { checked[check.load] = true }
		if checked.len != loads.len { continue }
		// Every other semantic use must be a difference of these same two guard
		// values. Register snapshots are retained: replacing the load preserves
		// its actual guard value rather than inventing zero for a live register.
		for load in loads {
			for id, i in f.insts {
				if i.op == .nop || i.op in [.set_reg, .copy] { continue }
				if i.a != load && i.b != load && i.c != load { continue }
				if i.op == .call {
					mut check_call := false
					for check in checks { if check.call == id { check_call = true } }
					if check_call { continue }
				}
				if i.op !in [.eq, .ne, .sub, .bxor] {
					valid = false
					break
				}
				other := if i.a == load { i.b } else { i.a }
				if canary_source(f, context, other) != source && unmask_canary(f, values, id).mask < 0 {
					valid = false
					break
				}
			}
		}
		if !valid { continue }
		source_value := entry_canary(mut f, context.canary_sources[source], masked, mask.offset)
		for check in checks {
			if check.call >= 0 {
				f.insts[check.call].op = .nop
				for id in 0 .. f.insts.len {
					if f.insts[id].op == .get_reg && f.insts[id].imm == u64(check.call + 1) {
						f.insts[id].op = .nop
					}
				}
			} else {
				old := f.blocks[check.block].term
				f.blocks[check.block].term = ir.Term{ ...old, kind: .jump, target: check.pass, other: -1, cond: -1 }
			}
		}
		for load in loads {
			f.insts[load] = ir.Inst{ ...f.insts[load], op: .copy, a: source_value, b: -1, c: -1 }
		}
		for pos in slot.first .. slot.first + slot.len {
			access := scan.accesses[scan.order[pos]]
			if access.store { f.insts[access.inst].op = .nop }
		}
		// Drop predecessor entries for the edges just removed. The optimizer can
		// subsequently remove the now unreachable failure blocks.
		cfg := ir.control_flow(&f)
		for index in 0 .. f.phis.len {
			mut inputs := []ir.PhiInput{}
			block := f.phis[index].block
			for input in f.phis[index].inputs {
				if input.pred in cfg.predecessors[block] { inputs << input }
			}
			f.phis[index].inputs = inputs
		}
		return Canary{ found: true, offset: slot.lo, checks: checks.len, source: context.canary_sources[source], has_mask: masked, mask: mask.offset }
	}
	return Canary{}
}
