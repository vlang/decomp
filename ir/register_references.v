// SPDX-License-Identifier: MIT
module ir

pub struct RegisterRead {
pub:
	address  u64
	register int
pub mut:
	value int
}

pub struct RegisterInput {
pub:
	register int
	low_bit  int
}

// Keep original register-read IDs through SSA rewriting. Dead-value removal
// normally discards those IDs after forwarding their uses.
pub fn build_ssa_register_reads(mut f Function) ![]RegisterRead {
	if f.form != .registers {
		return error('register reference analysis needs lifted register form')
	}
	mut reads := []RegisterRead{}
	for id, inst in f.insts {
		if inst.op == .get_reg {
			reads << RegisterRead{ address: inst.address, register: inst.reg, value: id }
		}
	}
	fixed := map[int]u64{}
	build_ssa_impl(mut f, &fixed, mut reads)!
	return reads
}

// Follow the requested bit span through copies and register slices. Every bit
// in the span must come from one unchanged range of one entry register.
pub fn (f &Function) register_input(value int, low_bit int, width int) ?RegisterInput {
	if low_bit < 0 || width <= 0 || width > 64 { return none }
	mut id := value
	mut bit := low_bit
	for _ in 0 .. 128 {
		if id < 0 || id >= f.insts.len { return none }
		inst := &f.insts[id]
		if bit > inst.bits - width { return none }
		match inst.op {
			.entry_reg { return RegisterInput{ register: inst.reg, low_bit: bit } }
			.copy, .trunc, .sext, .zext { id = inst.a }
			.bor, .bxor {
				// ARM64 MOV can lift as OR from the zero register.
				if is_const(f, inst.a, 0) {
					id = inst.b
				} else if is_const(f, inst.b, 0) {
					id = inst.a
				} else {
					return none
				}
			}
			.extract {
				bit += int(inst.imm)
				id = inst.a
			}
			.insert {
				lo := int(inst.imm)
				hi := lo + f.insts[inst.b].bits
				if bit >= lo && bit + width <= hi {
					bit -= lo
					id = inst.b
				} else if bit + width <= lo || bit >= hi {
					id = inst.a
				} else {
					return none
				}
			}
			else { return none }
		}
	}
	return none
}
