// SPDX-License-Identifier: MIT
// fd-opt/ssa.rs: sealed-block SSA construction (Braun et al.). The read walk
// uses explicit stacks, so deep/irreducible CFGs do not consume the C stack.
module ir

const ssa_in_progress = -2147483647 - 1

struct SsaWaiting {
	reg int
	phi int
}

struct SsaReadFrame {
mut:
	block         int
	phi           int = -1
	next_pred     int
	incoming_base int
	walk_base     int
}

struct SsaBuild {
mut:
	cfg          Cfg
	defs         []int
	unfilled     []int
	waiting      [][]SsaWaiting
	entry_values []int
	written      []bool
	active       []bool
	fixed        map[int]u64
}

pub fn build_ssa(mut f Function) ! {
	fixed := map[int]u64{}
	build_ssa_with(mut f, &fixed)!
}

pub fn build_ssa_with(mut f Function, entry_values &map[int]u64) ! {
	mut reads := []RegisterRead{}
	build_ssa_impl(mut f, entry_values, mut reads)!
}

fn build_ssa_impl(mut f Function, entry_values &map[int]u64, mut reads []RegisterRead) ! {
	if f.form != .registers { return }
	verify(&f)!
	mut cfg := control_flow(&f)
	for bid in 0 .. f.blocks.len {
		if cfg.rank[bid] >= 0 { continue }
		for id in f.blocks[bid].instructions { f.insts[id].op = .nop }
		f.blocks[bid].instructions.clear()
		f.blocks[bid].term = Term{ kind: .unreachable }
	}
	if cfg.predecessors[f.entry].len > 0 {
		old := f.entry
		front := f.add_block(synthetic_address(&f))
		f.set_term(front, Term{ kind: .jump, target: old })
		f.entry = front
	}
	cfg = control_flow(&f)
	mut s := SsaBuild{ cfg: cfg, defs: []int{len: f.blocks.len * register_count, init: -1}, unfilled: []int{len: f.blocks.len}, waiting: [][]SsaWaiting{len: f.blocks.len}, entry_values: []int{len: register_count, init: -1}, written: []bool{len: register_count}, active: []bool{len: register_count}, fixed: (*entry_values).clone() }
	s.active[stack_register(f.abi)] = true
	for bid in s.cfg.order {
		s.unfilled[bid] = s.cfg.predecessors[bid].len
		if f.blocks[bid].term.kind == .tail_call {
			for reg in tail_registers(f.abi) { s.active[reg] = true }
		}
		for id in f.blocks[bid].instructions {
			inst := f.insts[id]
			if inst.op in [.get_reg, .set_reg] { s.active[inst.reg] = true }
			if inst.op == .set_reg { s.written[inst.reg] = true }
			if inst.op in [.call, .unknown] {
				writes := ssa_effect_writes(&f, inst)
				for reg in writes {
					if register_bits(reg) <= 64 {
						s.active[reg] = true
						s.written[reg] = true
					}
				}
				if inst.op == .unknown {
					for reg in f.effects[int(inst.imm)].reads {
						if register_bits(reg) <= 64 { s.active[reg] = true }
					}
				}
			}
		}
	}
	for bid in s.cfg.order {
		ids := f.blocks[bid].instructions.clone()
		for id in ids {
			inst := f.insts[id]
			if inst.op == .get_reg {
				value := ssa_read(mut f, mut s, bid, inst.reg)
				f.insts[id] = if f.insts[value].bits == inst.bits {
					as_copy(inst, value)
				} else {
					Inst{
						...inst
						op:  if f.insts[value].bits > inst.bits {
							Op.trunc
						} else {
							Op.zext
						}
						a:   value
						b:   -1
						c:   -1
						reg: -1
					}
				}
			} else if inst.op == .set_reg {
				mut value := f.resolve_value(inst.a)
				bits := ssa_reg_bits(inst.reg)
				if f.insts[value].bits != bits {
					value = f.insert_before(id, Inst{
						op:      if f.insts[value].bits > bits {
							Op.trunc
						} else {
							Op.zext
						}
						bits:    bits
						a:       value
						address: inst.address
					})
				}
				s.defs[bid * register_count + inst.reg] = value
			} else if inst.op in [.call, .unknown] {
				mut snapshot := []int{len: register_count, init: -1}
				for reg in 0 .. register_count {
					if s.active[reg] { snapshot[reg] = ssa_read(mut f, mut s, bid, reg) }
				}
				if inst.op == .call {
					f.calls[int(inst.imm)].state = snapshot
				} else {
					f.effects[int(inst.imm)].state = snapshot
				}
				for reg in ssa_effect_writes(&f, inst) {
					if register_bits(reg) <= 64 { s.defs[bid * register_count + reg] = -id - 2 }
				}
			}
		}
		for next in s.cfg.successors[bid] {
			s.unfilled[next]--
			if s.unfilled[next] != 0 { continue }
			waiting := s.waiting[next].clone()
			for item in waiting {
				mut inputs := []PhiInput{}
				for pred in s.cfg.predecessors[next] {
					inputs << PhiInput{pred, ssa_read(mut f, mut s, pred, item.reg)}
				}
				value := ssa_merge(mut f, next, item.reg, item.phi, inputs)
				if s.defs[next * register_count + item.reg] == item.phi {
					s.defs[next * register_count + item.reg] = value
				}
			}
			s.waiting[next].clear()
		}
	}
	for bid in s.cfg.order {
		mut state := []int{len: register_count, init: -1}
		for reg in 0 .. register_count {
			if s.active[reg] { state[reg] = ssa_read(mut f, mut s, bid, reg) }
		}
		if f.blocks[bid].term.kind == .tail_call && f.blocks[bid].term.site >= 0 {
			f.calls[f.blocks[bid].term.site].state = state.clone()
		}
		f.blocks[bid].register_out = state
	}
	f.form = .ssa
	resolve_copies_and_reads(mut f, mut reads)
	simplify_phis(mut f)
	resolve_copies_and_reads(mut f, mut reads)
	if reads.len == 0 { remove_dead_values(mut f) }
	f.infer_parameters()
	verify(&f)!
}

fn ssa_reg_bits(reg int) int {
	return if register_bits(reg) > 64 { 64 } else { register_bits(reg) }
}

fn ssa_effect_writes(f &Function, inst Inst) []int {
	if inst.op == .unknown { return f.effects[int(inst.imm)].writes.clone() }
	return f.calls[int(inst.imm)].written_registers(f.abi)
}

fn ssa_entry(mut f Function, mut s SsaBuild, reg int) int {
	if s.entry_values[reg] >= 0 { return s.entry_values[reg] }
	inst := if value := s.fixed[reg] {
		Inst{ op: .constant, bits: ssa_reg_bits(reg), imm: value, reg: reg }
	} else {
		Inst{ op: .entry_reg, bits: ssa_reg_bits(reg), reg: reg }
	}
	value := f.prepend(f.entry, inst)
	s.entry_values[reg] = value
	return value
}

fn ssa_merge(mut f Function, block int, reg int, existing int, raw []PhiInput) int {
	mut same := -1
	mut agree := true
	mut inputs := []PhiInput{cap: raw.len}
	for input in raw {
		value := f.resolve_value(input.value)
		inputs << PhiInput{input.pred, value}
		if value == existing { continue }
		if same < 0 {
			same = value
		} else if same != value {
			agree = false
		}
	}
	if agree && same >= 0 {
		if existing >= 0 { f.insts[existing] = as_copy(f.insts[existing], same) }
		return same
	}
	phi := if existing >= 0 { existing } else { f.add_phi(block, ssa_reg_bits(reg)) }
	f.insts[phi].reg = reg
	f.set_phi_inputs(phi, inputs)
	return phi
}

fn ssa_read(mut f Function, mut s SsaBuild, start int, reg int) int {
	if !s.written[reg] { return ssa_entry(mut f, mut s, reg) }
	mut at := start
	mut walk := []int{}
	mut frames := []SsaReadFrame{}
	mut incoming := []PhiInput{}
	mut walk_base := 0
	for {
		mut value := -1
		for {
			cell := at * register_count + reg
			definition := s.defs[cell]
			if definition == ssa_in_progress {
				for index := frames.len - 1; index >= 0; index-- {
					if frames[index].block != at { continue }
					if frames[index].phi < 0 {
						frames[index].phi = f.add_phi(at, ssa_reg_bits(reg))
						f.insts[frames[index].phi].reg = reg
					}
					value = frames[index].phi
					break
				}
				assert value >= 0
				break
			}
			if definition >= 0 {
				value = f.resolve_value(definition)
			} else if definition < -1 {
				effect := -definition - 2
				inst := f.insts[effect]
				clobbered := inst.op == .call && reg in f.calls[int(inst.imm)].clobbers
				value = f.insert_after(effect, Inst{
					op:         if clobbered {
						Op.undef
					} else {
						Op.get_reg
					}
					bits:       ssa_reg_bits(reg)
					reg:        reg
					imm:        if clobbered {
						u64(0)
					} else {
						u64(effect + 1)
					}
					address:    inst.address
					undef_kind: if clobbered {
						UndefKind.clobber
					} else {
						UndefKind.arbitrary
					}
				})
			} else if s.unfilled[at] > 0 {
				value = f.add_phi(at, ssa_reg_bits(reg))
				f.insts[value].reg = reg
				s.waiting[at] << SsaWaiting{reg, value}
			} else if s.cfg.predecessors[at].len == 0 {
				value = ssa_entry(mut f, mut s, reg)
			} else if s.cfg.predecessors[at].len == 1 {
				walk << at
				at = s.cfg.predecessors[at][0]
				continue
			} else {
				s.defs[cell] = ssa_in_progress
				frames << SsaReadFrame{ block: at, incoming_base: incoming.len, walk_base: walk_base }
				walk_base = walk.len
				at = s.cfg.predecessors[at][0]
				continue
			}
			s.defs[cell] = value
			break
		}
		for {
			for i in walk_base .. walk.len { s.defs[walk[i] * register_count + reg] = value }
			walk.trim(walk_base)
			if frames.len == 0 { return value }
			index := frames.len - 1
			block := frames[index].block
			incoming << PhiInput{s.cfg.predecessors[block][frames[index].next_pred], value}
			frames[index].next_pred++
			if frames[index].next_pred < s.cfg.predecessors[block].len {
				at = s.cfg.predecessors[block][frames[index].next_pred]
				break
			}
			frame := frames.pop()
			inputs := incoming[frame.incoming_base..].clone()
			incoming.trim(frame.incoming_base)
			value = ssa_merge(mut f, frame.block, reg, frame.phi, inputs)
			s.defs[frame.block * register_count + reg] = value
			walk_base = frame.walk_base
		}
	}
	return -1
}
