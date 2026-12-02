// SPDX-License-Identifier: MIT
module ir

// verify checks instruction placement, value widths, effect sites, CFG targets
// and dominance. Invalid input produces a diagnostic instead of an indexing panic.
pub fn verify(f &Function) ! {
	if f.blocks.len == 0 || f.entry < 0 || f.entry >= f.blocks.len {
		return error('IR function has no valid entry block')
	}
	mut owners := []int{len: f.insts.len, init: -1}
	mut positions := []int{len: f.insts.len, init: -1}
	for bid in 0 .. f.blocks.len {
		for pos, id in f.blocks[bid].instructions {
			if id < 0 || id >= f.insts.len {
				return error('block ${bid}: invalid instruction ID ${id}')
			}
			if owners[id] >= 0 { return error('instruction ${id} occurs in more than one block') }
			owners[id] = bid
			positions[id] = pos
		}
	}
	cfg := control_flow(f)
	for bid in 0 .. f.blocks.len {
		for id in f.blocks[bid].instructions {
			inst := f.insts[id]
			if inst.op == .nop { continue }
			if inst.bits < 0 || inst.bits > 64 || (inst.op.has_value() && inst.bits == 0) {
				return error('v${id}: unsupported width ${inst.bits}')
			}
			if inst.note < -1 || inst.note >= f.notes.len { return error('v${id}: invalid note') }
			if inst.op in [.entry_reg, .get_reg, .set_reg] && (inst.reg < 0 || inst.reg >= register_count) {
				return error('v${id}: invalid register ${inst.reg}')
			}
			if inst.op == .entry_reg && bid != f.entry {
				return error('v${id}: entry register must be defined in the entry block')
			}
			if inst.op in [.copy_in, .copy_out] {
				if inst.imm >= u64(f.local_bits.len) || f.local_bits[int(inst.imm)] != inst.bits {
					return error('v${id}: invalid unthreaded local or width')
				}
			}
			if inst.op == .phi {
				if inst.imm >= u64(f.phis.len) || f.phis[int(inst.imm)].block != bid {
					return error('v${id}: invalid phi site')
				}
				phi := &f.phis[int(inst.imm)]
				if phi.inputs.len != cfg.predecessors[bid].len {
					return error('v${id}: phi does not cover every predecessor')
				}
				mut seen := map[int]bool{}
				for input in phi.inputs {
					if input.pred !in cfg.predecessors[bid] || input.pred in seen {
						return error('v${id}: invalid or repeated phi predecessor')
					}
					seen[input.pred] = true
					verify_use(f, &cfg, &owners, &positions, input.value, input.pred, f.blocks[input.pred].instructions.len)!
					if f.insts[input.value].bits != inst.bits {
						return error('v${id}: phi input width differs')
					}
				}
			}
			for j in 0 .. inst.op.arity() {
				verify_use(f, &cfg, &owners, &positions, inst.operand(j), bid, positions[id])!
				if f.insts[inst.operand(j)].op == .intrinsic && inst.op != .intrinsic_result {
					return error('v${id}: intrinsic tuple used without a result projection')
				}
			}
			verify_types(f, id)!
			if inst.op == .intrinsic {
				if inst.imm >= u64(f.intrinsics.len) {
					return error('v${id}: invalid intrinsic site')
				}
				site := &f.intrinsics[int(inst.imm)]
				if site.name.len == 0 || inst.bits != 64 {
					return error('v${id}: malformed intrinsic token')
				}
				for bits in site.result_bits {
					if bits < 1 || bits > 64 {
						return error('v${id}: unsupported intrinsic result width')
					}
				}
				for arg in site.args {
					verify_use(f, &cfg, &owners, &positions, arg, bid, positions[id])!
				}
			} else if inst.op == .call {
				if inst.imm >= u64(f.calls.len) { return error('v${id}: invalid call site') }
				verify_call_site(f, &cfg, &owners, &positions, int(inst.imm), bid, positions[id])!
			} else if inst.op == .unknown {
				if inst.imm >= u64(f.effects.len) {
					return error('v${id}: invalid unknown-effect site')
				}
				for reg in f.effects[int(inst.imm)].reads {
					if reg < 0 || reg >= register_count {
						return error('invalid effect read register')
					}
				}
				for reg in f.effects[int(inst.imm)].writes {
					if reg < 0 || reg >= register_count {
						return error('invalid effect write register')
					}
				}
			}
		}
		term := f.blocks[bid].term
		if term.note < -1 || term.note >= f.notes.len {
			return error('block ${bid}: invalid terminator note')
		}
		if term.kind == .unset { return error('block ${bid} has no terminator') }
		if term.site < -1 || (term.site >= 0 && (term.kind != .tail_call || term.site >= f.calls.len)) {
			return error('block ${bid}: invalid tail-call site')
		}
		if term.site >= 0 {
			verify_call_site(f, &cfg, &owners, &positions, term.site, bid, f.blocks[bid].instructions.len)!
		}
		if term.kind in [.jump, .branch] && (term.target < 0 || term.target >= f.blocks.len) {
			return error('block ${bid}: invalid branch target ${term.target}')
		}
		if term.kind == .branch {
			if term.other < 0 || term.other >= f.blocks.len {
				return error('block ${bid}: invalid alternative target')
			}
			verify_use(f, &cfg, &owners, &positions, term.cond, bid, f.blocks[bid].instructions.len)!
			if f.insts[term.cond].bits != 1 {
				return error('block ${bid}: branch condition must have width 1')
			}
		}
		if term.value >= 0 {
			verify_use(f, &cfg, &owners, &positions, term.value, bid, f.blocks[bid].instructions.len)!
		}
	}
	for id, owner in owners {
		if owner < 0 && f.insts[id].op != .nop {
			return error('v${id}: instruction is not in any block')
		}
	}
}

fn verify_call_site(f &Function, cfg &Cfg, owners &[]int, positions &[]int, index int, block int, position int) ! {
	site := &f.calls[index]
	if site.has_abi && site.abi.is_arm64() != f.abi.is_arm64() {
		return error('call convention does not match the function architecture')
	}
	if site.result_reg >= 0 && !valid_storage_register(site.result_reg, f.abi.is_arm64()) {
		return error('invalid call result storage register')
	}
	if site.stack_params.len > 32 { return error('too many asserted stack parameters') }
	for param in site.stack_params {
		if param.bits !in [8, 16, 32, 64] || param.offset < return_address_size(site.effective_abi(f.abi)) || param.offset > 1048576 {
			return error('invalid asserted call stack storage')
		}
	}
	if site.indirect >= 0 { verify_use(f, cfg, owners, positions, site.indirect, block, position)! }
	for arg in site.args { verify_use(f, cfg, owners, positions, arg, block, position)! }
	if site.arg_regs.len > 0 && site.args.len != site.arg_regs.len {
		return error('call snapshot values and registers differ in length')
	}
	if site.signature_asserted {
		if !site.asserted || !site.effects_known || site.parameter_regs.len > 32 {
			return error('invalid asserted call signature metadata')
		}
		mut stack_count := 0
		mut seen := map[int]bool{}
		for reg in site.parameter_regs {
			if reg == -1 {
				stack_count++
				continue
			}
			if !valid_storage_register(reg, f.abi.is_arm64()) || reg in seen
				|| (f.form == .registers && reg !in site.arg_regs) {
				return error('invalid asserted parameter storage or missing register snapshot')
			}
			seen[reg] = true
		}
		if stack_count != site.stack_params.len {
			return error('asserted parameter order and stack storage differ')
		}
		if site.result_reg >= 0 && site.result_reg !in site.writes {
			return error('asserted result storage is missing from the call write set')
		}
	} else if site.parameter_regs.len > 0 {
		return error('ordered parameter storage requires an asserted call signature')
	}
	for reg in site.arg_regs {
		if reg < 0 || reg >= register_count { return error('invalid call argument register') }
	}
	for reg in site.written_registers(f.abi) {
		if reg < 0 || reg >= register_count { return error('invalid call write register') }
	}
	for reg in site.clobbers {
		if reg in site.writes { return error('call result write and clobber sets overlap') }
	}
}

fn verify_use(f &Function, cfg &Cfg, owners &[]int, positions &[]int, value int, block int, position int) ! {
	if value < 0 || value >= f.insts.len {
		return error('block ${block}: invalid operand v${value}')
	}
	if !f.insts[value].op.has_value() { return error('v${value} does not produce a value') }
	def_block := owners[value]
	if def_block < 0 { return error('v${value} has no defining block') }
	if def_block == block {
		if positions[value] >= position { return error('v${value} is used before its definition') }
	} else if cfg.rank[block] >= 0 && !cfg.dominates(def_block, block) {
		return error('v${value} does not dominate its use in block ${block}')
	}
}

fn verify_types(f &Function, id int) ! {
	inst := f.insts[id]
	a_bits := if inst.a >= 0 && inst.a < f.insts.len { f.insts[inst.a].bits } else { 0 }
	b_bits := if inst.b >= 0 && inst.b < f.insts.len { f.insts[inst.b].bits } else { 0 }
	c_bits := if inst.c >= 0 && inst.c < f.insts.len { f.insts[inst.c].bits } else { 0 }
	mut valid := true
	match inst.op {
		.intrinsic_result {
			valid = inst.a >= 0 && inst.a < f.insts.len && f.insts[inst.a].op == .intrinsic
			if valid {
				site_id := f.insts[inst.a].imm
				valid = site_id < u64(f.intrinsics.len)
				if valid {
					site := &f.intrinsics[int(site_id)]
					valid = inst.imm < u64(site.result_bits.len) && site.result_bits[int(inst.imm)] == inst.bits
				}
			}
		}
		.add, .sub, .mul, .mul_hi_u, .mul_hi_s, .udiv, .sdiv, .urem, .srem,
		.band, .bor, .bxor, .umin, .umax, .smin, .smax {
			valid = a_bits == inst.bits && b_bits == inst.bits
		}
		.copy, .copy_out, .neg, .bit_not, .bswap, .ctz, .clz, .popcount, .set_reg {
			valid = a_bits == inst.bits
		}
		.shl, .lshr, .ashr, .rol, .ror { valid = a_bits == inst.bits }
		.eq, .ne, .ult, .ule, .ugt, .uge, .slt, .sle, .sgt, .sge {
			valid = inst.bits == 1 && a_bits == b_bits
		}
		.zext, .sext { valid = inst.bits >= a_bits }
		.trunc { valid = inst.bits <= a_bits }
		.extract { valid = inst.imm <= 64 && u64(inst.bits) + inst.imm <= u64(a_bits) }
		.insert {
			valid = inst.bits == a_bits && inst.imm <= 64 && u64(b_bits) + inst.imm <= u64(inst.bits)
		}
		.concat { valid = inst.bits == a_bits + b_bits }
		.select { valid = a_bits == 1 && b_bits == inst.bits && c_bits == inst.bits }
		.fadd, .fsub, .fmul, .fdiv {
			valid = inst.bits in [32, 64] && a_bits == inst.bits && b_bits == inst.bits
		}
		.fsqrt { valid = inst.bits in [32, 64] && a_bits == inst.bits }
		.ffma {
			valid = inst.bits in [32, 64] && a_bits == inst.bits && b_bits == inst.bits && c_bits == inst.bits
		}
		.fround { valid = inst.bits in [32, 64] && a_bits == inst.bits && inst.imm < 4 }
		.sitofp, .fconvert, .fptosi_trunc, .fptosi_round {
			valid = inst.bits in [32, 64] && a_bits in [32, 64]
		}
		.feq, .flt, .fle, .funordered {
			valid = inst.bits == 1 && a_bits in [32, 64] && b_bits == a_bits
		}
		.udiv_wide, .urem_wide, .sdiv_wide, .srem_wide {
			valid = a_bits == inst.bits && b_bits == inst.bits && c_bits == inst.bits
		}
		.add_carry, .add_overflow, .sub_borrow, .sub_overflow {
			valid = inst.bits == 1 && a_bits == b_bits && c_bits == 1
		}
		.store { valid = b_bits == inst.bits && inst.bits > 0 && inst.bits % 8 == 0 }
		.load { valid = inst.bits > 0 && inst.bits % 8 == 0 }
		.trap_if { valid = a_bits == 1 }
		.parity { valid = inst.bits == 1 }
		else {}
	}
	if !valid { return error('v${id} (${inst.op}): incompatible operand/result widths') }
}
