// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Independent structural contract check, adapted from interface/check.rs.
module analysis

import ir

fn taint_at(masks &[]u64, value int) u64 {
	return if value >= 0 && value < masks.len { (*masks)[value] } else { u64(0) }
}

fn forward_bits(f &ir.Function, id int, masks &[]u64) u64 {
	i := f.insts[id]
	a := taint_at(masks, i.a)
	b := taint_at(masks, i.b)
	c := taint_at(masks, i.c)
	mut out := u64(0)
	match i.op {
		.copy, .trunc, .zext { out = a }
		.sext {
			width := f.insts[i.a].bits
			out = a
			if width > 0 && a & (u64(1) << (width - 1)) != 0 { out |= ~ir.width_mask(width) }
		}
		.extract {
			if i.imm < 64 { out = a >> i.imm }
		}
		.insert {
			field := if i.imm < 64 { ir.width_mask(f.insts[i.b].bits) << i.imm } else { u64(0) }
			out = (a & ~field) | if i.imm < 64 { b << i.imm } else { u64(0) }
		}
		.concat {
			width := f.insts[i.b].bits
			out = b | if width < 64 { a << width } else { u64(0) }
		}
		.phi {
			for input in f.phis[int(i.imm)].inputs { out |= taint_at(masks, input.value) }
		}
		.band {
			out = a | b
			if k := constant(f, i.a) { out &= k }
			if k := constant(f, i.b) { out &= k }
		}
		.bor {
			out = a | b
			if k := constant(f, i.a) { out &= ~k }
			if k := constant(f, i.b) { out &= ~k }
		}
		.bxor, .bit_not { out = a | b }
		.add, .sub, .mul, .neg {
			inputs := a | b
			if inputs != 0 {
				mut first := 0
				for first < 64 && inputs & (u64(1) << first) == 0 { first++ }
				out = ~ir.width_mask(first)
			}
		}
		.shl, .lshr, .ashr {
			if b != 0 {
				out = ~u64(0)
			} else if shift := constant(f, i.b) {
				if i.op == .shl {
					out = if shift < 64 { a << shift } else { u64(0) }
				} else {
					out = if shift < 64 { a >> shift } else { u64(0) }
					if i.op == .ashr && a & (u64(1) << (i.bits - 1)) != 0 {
						out |= ~ir.width_mask(if shift < u64(i.bits) {
							i.bits - int(shift)
						} else {
							0
						})
					}
				}
			} else if a != 0 {
				out = ~u64(0)
			}
		}
		.intrinsic {
			for operand in f.value_operands(id) {
				if taint_at(masks, operand) != 0 { out = ~u64(0) }
			}
		}
		.select { out = if a != 0 { ~u64(0) } else { b | c } }
		else {
			if f.instruction_is_pure(id) && a | b | c != 0 { out = ~u64(0) }
		}
	}
	return out & ir.width_mask(i.bits)
}

fn returned_bits_are_observable(f &ir.Function, cfg &ir.Cfg, masks &[]u64, value int, reg int) bool {
	if taint_at(masks, value) == 0 { return false }
	mut pending := [value]
	mut seen := []bool{len: f.insts.len}
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 || seen[id] { continue }
		seen[id] = true
		i := f.insts[id]
		// A path that returns a register's own unchanged entry value preserves
		// it, even when another path defines a result and the values join in a
		// phi. Computed arms must still be checked for every tainted bit.
		if i.op == .entry_reg && i.reg == reg { continue }
		if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << input.value }
			}
		} else if taint_at(masks, id) != 0 {
			return true
		}
	}
	return false
}

fn first_observable_read(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, contract &FunctionContract, entry int, bits u64) int {
	mut masks := []u64{len: f.insts.len}
	masks[entry] = bits
	mut changed := true
	for changed {
		changed = false
		for id, i in f.insts {
			if i.op == .nop { continue }
			if i.op in [.load, .store, .trap_if, .udiv, .urem, .sdiv, .srem, .udiv_wide, .urem_wide,
				.sdiv_wide, .srem_wide] {
				for value in f.value_operands(id) { if taint_at(&masks, value) != 0 { return id } }
			} else if i.op == .intrinsic && !f.instruction_is_pure(id) {
				for value in f.value_operands(id) { if taint_at(&masks, value) != 0 { return id } }
			} else if i.op == .call {
				site := &f.calls[int(i.imm)]
				if taint_at(&masks, site.indirect) != 0 { return id }
				callee := callee_view(ctx, i.address, site.target)
				for pos, value in site.args {
					reg := site.arg_regs[pos]
					if callee.kind == .summary && !callee.contract.reads.contains(reg) && callee.contract.params.registers(callee.contract.effective_abi(f.abi)).contains(reg) && entry_copy(f, value) == reg {
						continue
					}
					if taint_at(&masks, value) & ir.width_mask(callee_read_bits(f, ctx, callee, reg)) != 0 {
						return id
					}
				}
			} else if i.op == .unknown {
				effect := &f.effects[int(i.imm)]
				for reg in effect.reads {
					if taint_at(&masks, snapshot_value(&effect.state, reg)) != 0 { return id }
				}
			}
			if f.instruction_is_pure(id) && i.op != .entry_reg {
				added := forward_bits(f, id, &masks)
				if added & ~masks[id] != 0 {
					masks[id] |= added
					changed = true
				}
			}
		}
	}
	for block, b in f.blocks {
		t := b.term
		if t.kind == .branch && taint_at(&masks, t.cond) != 0 { return -block - 2 }
		if t.kind in [.tail_call, .indirect_jump, .invalid] && taint_at(&masks, t.value) != 0 {
			return -block - 2
		}
		if t.kind == .ret {
			for reg, value in b.register_out {
				if value < 0 || (reg != ir.stack_register(f.abi) && !contract.writes.contains(reg)) {
					continue
				}
				if returned_bits_are_observable(f, cfg, &masks, value, reg) { return -block - 2 }
			}
		} else if t.kind == .tail_call {
			reads, preserves, _ := tail_sets(f, ctx, block)
			callee := callee_view(ctx, t.address, t.target_address)
			for reg, value in b.register_out {
				// A tail argument observes the same width as an ordinary call.
				// A separately returned register still exposes its full value.
				read_mask := if reg == ir.stack_register(f.abi) {
					~u64(0)
				} else if reads.contains(reg) {
					ir.width_mask(callee_read_bits(f, ctx, callee, reg))
				} else {
					u64(0)
				}
				if taint_at(&masks, value) & read_mask != 0 { return -block - 2 }
				returned := (preserves.contains(reg) || callee.opaque) && contract.writes.contains(reg)
				if returned && returned_bits_are_observable(f, cfg, &masks, value, reg) {
					return -block - 2
				}
			}
		} else if t.kind in [.indirect_jump, .invalid] {
			for value in b.register_out { if taint_at(&masks, value) != 0 { return -block - 2 } }
		}
	}
	return -1
}

// check_contract independently follows entry bits forward to observable uses and
// checks plain exit contradictions. A failure is evidence against publishing the
// contract, not proof that a presentation guess is true or false.
pub fn check_contract(f &ir.Function, ctx &InterfaceContext, frame &FrameInfo, contract &FunctionContract) ! {
	if !contract.known { return }
	cfg := ir.control_flow(f)
	for id, i in f.insts {
		if i.op != .entry_reg || i.reg == ir.stack_register(f.abi) || ir.is_flag_register(i.reg) {
			continue
		}
		bits := if contract.reads.contains(i.reg) {
			~ir.width_mask(contract.read_bits(f.abi, i.reg))
		} else {
			~u64(0)
		}
		if bits == 0 { continue }
		at := first_observable_read(f, &cfg, ctx, contract, id, bits & ir.width_mask(i.bits))
		if at != -1 {
			return error('entry ${ir.register_name(i.reg)} has an observable use beyond the contract read set/width at ${at}')
		}
	}
	tracked := tracked_registers(f.abi)
	preserved := contract.preserved(tracked)
	results, _ := unknown_sets(f.abi, ctx)
	written := if ctx.has_written { ctx.written } else { written_registers(f) }
	for block, b in f.blocks {
		if b.term.kind in [.indirect_jump, .invalid] {
			for reg in ir.caller_saved_registers(f.abi) {
				if preserved.contains(reg) {
					return error('${ir.register_name(reg)} called preserved across unresolved continuation')
				}
			}
		}
		if b.term.kind == .tail_call {
			_, callee_preserves, returns := tail_sets(f, ctx, block)
			if returns && !preserved.difference(callee_preserves).empty() {
				return error('contract preserves a register the tail callee changes')
			}
		}
		if b.term.kind != .ret { continue }
		mut proven := RegisterSet{}
		for exit in frame.exits {
			if exit.block == block {
				proven = exit.preserved.union(exit.restored)
				break
			}
		}
		for reg in preserved.registers() {
			if proven.contains(reg) { continue }
			value := resolved(f, snapshot_value(&b.register_out, reg))
			if value < 0 {
				if !callee_saved(f.abi).contains(reg) && written.contains(reg) {
					return error('${ir.register_name(reg)} called preserved but not visible at return')
				}
				continue
			}
			i := f.insts[value]
			if i.op != .phi && !(i.op == .entry_reg && i.reg == reg) {
				return error('${ir.register_name(reg)} called preserved but changed at return')
			}
		}
		for reg, value in b.register_out {
			if value < 0 || !results.contains(reg) || !contract.clobbers.contains(reg) { continue }
			i := f.insts[resolved(f, value)]
			if (i.op !in [.entry_reg, .phi, .undef]) || (i.op == .undef && i.undef_kind != .clobber) || (i.op == .entry_reg && i.reg != reg) {
				return error('${ir.register_name(reg)} called clobbered but returned with a value')
			}
		}
	}
}
