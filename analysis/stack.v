// Copyright (c) 2026 fast-decomp and V decomp contributors. MIT license.
module analysis

import ir

// simplify applies presentation cleanups under the documented x86 ABI premise:
// arithmetic status flags are not results. DF remains observable at a return or
// call because the ABI requires it clear. Unknown exits preserve every flag.
// Stack forwarding retains all stores and their order; a load is replaced only
// after a successful same-width store to the identical non-escaped stack slot,
// with no intervening possible alias write, call, or unknown memory writer.
pub fn simplify(mut f ir.Function) ! {
	ir.verify(&f)!
	forward_stack_slots(mut f)
	ir.optimize(mut f)!
	for eliminate_dead_flags(mut f) { ir.optimize(mut f)! }
}

const arithmetic_flags = (u64(0x7f) << 16) | (u64(0xf) << 23)
const direction_flag = u64(1) << 22

fn flag_reads(f &ir.Function, inst ir.Inst) u64 {
	if inst.op == .get_reg && ir.is_flag_register(inst.reg) { return flag_mask(inst.reg) }
	mut reads := u64(0)
	if inst.op == .unknown {
		for reg in f.effects[int(inst.imm)].reads {
			if ir.is_flag_register(reg) { reads |= flag_mask(reg) }
		}
	} else if inst.op == .call {
		reads = direction_flag
		for reg in f.calls[int(inst.imm)].arg_regs {
			if ir.is_flag_register(reg) { reads |= flag_mask(reg) }
		}
	}
	return reads
}

fn flag_writes(f &ir.Function, inst ir.Inst) u64 {
	if inst.op == .set_reg && ir.is_flag_register(inst.reg) { return flag_mask(inst.reg) }
	mut writes := u64(0)
	if inst.op == .unknown {
		for reg in f.effects[int(inst.imm)].writes {
			if ir.is_flag_register(reg) { writes |= flag_mask(reg) }
		}
	} else if inst.op == .call {
		for reg in f.calls[int(inst.imm)].written_registers(f.abi) {
			if ir.is_flag_register(reg) { writes |= flag_mask(reg) }
		}
	}
	return writes
}

fn flag_mask(reg int) u64 {
	return u64(1) << if reg >= 166 { reg - 166 + 23 } else { reg }
}

fn exit_flag_reads(term ir.Term) u64 {
	return match term.kind {
		.ret { direction_flag }
		.tail_call, .indirect_jump, .trap, .invalid, .unset { arithmetic_flags }
		else { u64(0) }
	}
}

fn eliminate_dead_flags(mut f ir.Function) bool {
	cfg := ir.control_flow(&f)
	n := f.blocks.len
	mut uses := []u64{len: n}
	mut defs := []u64{len: n}
	mut live := []u64{len: n}
	mut removed := false
	for bid in 0 .. n {
		for id in f.blocks[bid].instructions {
			inst := f.insts[id]
			uses[bid] |= flag_reads(&f, inst) & ~defs[bid]
			defs[bid] |= flag_writes(&f, inst)
		}
	}
	mut changed := true
	for changed {
		changed = false
		for pos := cfg.order.len - 1; pos >= 0; pos-- {
			bid := cfg.order[pos]
			mut out := exit_flag_reads(f.blocks[bid].term)
			for successor in cfg.successors[bid] { out |= live[successor] }
			value := uses[bid] | (out & ~defs[bid])
			if value != live[bid] {
				live[bid] = value
				changed = true
			}
		}
	}
	for bid in 0 .. n {
		mut out := exit_flag_reads(f.blocks[bid].term)
		for successor in cfg.successors[bid] { out |= live[successor] }
		for pos := f.blocks[bid].instructions.len - 1; pos >= 0; pos-- {
			id := f.blocks[bid].instructions[pos]
			inst := f.insts[id]
			writes := flag_writes(&f, inst)
			if inst.op == .set_reg && writes != 0 && out & writes == 0 {
				f.insts[id].op = .nop
				removed = true
			}
			out = (out & ~writes) | flag_reads(&f, inst)
		}
	}
	return removed
}

struct StackAddress {
	valid  bool
	offset i64
}

struct StackStore {
	offset i64
	bits   int
	value  int
}

fn shifted_stack(address StackAddress, delta i64) StackAddress {
	// Reject enormous displacements so offset arithmetic is bounded and cannot
	// overflow, even on deliberately malformed inputs.
	if !address.valid || delta < -0x40000000 || delta > 0x40000000 { return StackAddress{} }
	offset := address.offset + delta
	if offset < -0x10000000000 || offset > 0x10000000000 { return StackAddress{} }
	return StackAddress{true, offset}
}

fn forward_stack_slots(mut f ir.Function) {
	mut addresses := []StackAddress{len: f.insts.len}
	for bid in 0 .. f.blocks.len {
		mut stack_pointer := StackAddress{true, 0}
		mut frame_pointer := StackAddress{}
		mut stores := []StackStore{}
		mut byte_owner := map[i64]int{}
		mut escaped := false
		for pos in 0 .. f.blocks[bid].instructions.len {
			id := f.blocks[bid].instructions[pos]
			inst := f.insts[id]
			if inst.op == .get_reg && inst.bits == 64 {
				if inst.reg == ir.stack_register(f.abi) { addresses[id] = stack_pointer }
				if inst.reg == ir.frame_register(f.abi) { addresses[id] = frame_pointer }
			} else if inst.op == .copy {
				addresses[id] = addresses[inst.a]
			} else if inst.op in [.add, .sub] && inst.bits == 64 {
				if f.insts[inst.b].op == .constant {
					mut delta := i64(f.insts[inst.b].imm)
					if inst.op == .sub {
						if delta == i64(-9223372036854775807) - 1 { continue }
						delta = -delta
					}
					addresses[id] = shifted_stack(addresses[inst.a], delta)
				} else if inst.op == .add && f.insts[inst.a].op == .constant {
					addresses[id] = shifted_stack(addresses[inst.b], i64(f.insts[inst.a].imm))
				}
			} else if inst.op == .set_reg {
				if inst.reg == ir.stack_register(f.abi) { stack_pointer = addresses[inst.a] }
				if inst.reg == ir.frame_register(f.abi) { frame_pointer = addresses[inst.a] }
			} else if inst.op == .store {
				if addresses[inst.b].valid { escaped = true }
				address := addresses[inst.a]
				if escaped || !address.valid {
					byte_owner.clear()
					continue
				}
				store_id := stores.len
				stores << StackStore{address.offset, inst.bits, inst.b}
				for byte in 0 .. inst.bits / 8 { byte_owner[address.offset + byte] = store_id }
			} else if inst.op == .load {
				address := addresses[inst.a]
				if escaped || !address.valid { continue }
				store_id := byte_owner[address.offset] or { continue }
				store := stores[store_id]
				if store.offset != address.offset || store.bits != inst.bits { continue }
				mut intact := true
				for byte in 0 .. inst.bits / 8 {
					owner := byte_owner[address.offset + byte] or {
						intact = false
						break
					}
					if owner != store_id {
						intact = false
						break
					}
				}
				if intact {
					f.insts[id] = ir.Inst{ ...inst, op: .copy, a: store.value, b: -1, c: -1 }
				}
			} else if inst.op == .call {
				byte_owner.clear()
				for arg in f.calls[int(inst.imm)].args {
					if addresses[arg].valid { escaped = true }
				}
				for reg in f.calls[int(inst.imm)].writes {
					if reg == ir.stack_register(f.abi) { stack_pointer = StackAddress{} }
					if reg == ir.frame_register(f.abi) { frame_pointer = StackAddress{} }
				}
			} else if inst.op == .unknown {
				site := &f.effects[int(inst.imm)]
				if site.writes_memory { byte_owner.clear() }
				for reg in site.writes {
					if reg == ir.stack_register(f.abi) { stack_pointer = StackAddress{} }
					if reg == ir.frame_register(f.abi) { frame_pointer = StackAddress{} }
				}
			}
		}
		// Cross-block addresses require frame dataflow, so do not retain a local
		// affine proof after its block. Clearing only visited IDs stays linear.
		for id in f.blocks[bid].instructions { addresses[id] = StackAddress{} }
	}
}
