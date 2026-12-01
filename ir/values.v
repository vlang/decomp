// SPDX-License-Identifier: MIT
// Value/operand editing from fd-ir::{function,uses}; IDs remain stable until compact.
module ir

pub fn (f &Function) resolve_value(value int) int {
	return resolve_copy(f, value)
}

pub fn (mut f Function) prepend(block int, inst Inst) int {
	assert block >= 0 && block < f.blocks.len
	id := f.insts.len
	f.insts << inst
	f.blocks[block].instructions.insert(0, id)
	return id
}

pub fn (f &Function) instruction_block(value int) int {
	for bid, block in f.blocks {
		if value in block.instructions { return bid }
	}
	return -1
}

pub fn (mut f Function) insert_before(before int, inst Inst) int {
	for bid in 0 .. f.blocks.len {
		for pos, id in f.blocks[bid].instructions {
			if id != before { continue }
			value := f.insts.len
			f.insts << inst
			f.blocks[bid].instructions.insert(pos, value)
			return value
		}
	}
	panic('insert_before: instruction ${before} has no block')
}

pub fn (mut f Function) insert_after(after int, inst Inst) int {
	for bid in 0 .. f.blocks.len {
		for pos, id in f.blocks[bid].instructions {
			if id != after { continue }
			value := f.insts.len
			f.insts << inst
			f.blocks[bid].instructions.insert(pos + 1, value)
			return value
		}
	}
	panic('insert_after: instruction ${after} has no block')
}

pub fn (mut f Function) add_phi(block int, bits int) int {
	index := f.phis.len
	f.phis << Phi{ block: block }
	mut pos := 0
	for pos < f.blocks[block].instructions.len {
		op := f.insts[f.blocks[block].instructions[pos]].op
		if op !in [.phi, .entry_reg, .nop] { break }
		pos++
	}
	id := f.insts.len
	f.insts << Inst{ op: .phi, bits: bits, imm: u64(index), address: f.blocks[block].address }
	f.blocks[block].instructions.insert(pos, id)
	return id
}

pub fn (mut f Function) set_phi_inputs(value int, inputs []PhiInput) {
	assert value >= 0 && value < f.insts.len && f.insts[value].op == .phi
	f.phis[int(f.insts[value].imm)].inputs = inputs
}

// value_operands includes variadic operands stored in the phi/call/effect arenas.
// Snapshot operands are real machine-state observations at effect boundaries.
pub fn (f &Function) value_operands(value int) []int {
	inst := f.insts[value]
	mut out := []int{}
	for i in 0 .. inst.op.arity() { out << inst.operand(i) }
	if inst.op == .phi {
		for input in f.phis[int(inst.imm)].inputs { out << input.value }
	} else if inst.op == .intrinsic {
		out << f.intrinsics[int(inst.imm)].args
	} else if inst.op == .call {
		site := &f.calls[int(inst.imm)]
		out << site.args
		if site.indirect >= 0 { out << site.indirect }
		for reg, value in site.state {
			if value >= 0 && reg in [stack_register(f.abi), frame_register(f.abi)] { out << value }
		}
	} else if inst.op == .unknown {
		site := &f.effects[int(inst.imm)]
		for reg in site.reads {
			if reg < site.state.len && site.state[reg] >= 0 { out << site.state[reg] }
		}
	}
	return out
}

// Instruction users have their value ID; a terminator use is encoded as -block-1.
pub fn (f &Function) value_uses() [][]int {
	mut users := [][]int{len: f.insts.len}
	for id, inst in f.insts {
		if inst.op == .nop { continue }
		for operand in f.value_operands(id) {
			if operand >= 0 && operand < users.len { users[operand] << id }
		}
	}
	for bid, block in f.blocks {
		if block.term.kind in [.ret, .tail_call] {
			for value in block.register_out { if value >= 0 { users[value] << -bid - 1 } }
		}
		if block.term.kind == .tail_call && block.term.site >= 0 {
			for value in f.calls[block.term.site].args { users[value] << -bid - 1 }
			value := f.calls[block.term.site].indirect
			if value >= 0 { users[value] << -bid - 1 }
		}
		if block.term.cond >= 0 { users[block.term.cond] << -bid - 1 }
		if block.term.value >= 0 { users[block.term.value] << -bid - 1 }
	}
	return users
}

pub fn (mut f Function) replace_all_uses(old int, new int) {
	if old == new { return }
	for id in 0 .. f.insts.len {
		if f.insts[id].a == old { f.insts[id].a = new }
		if f.insts[id].b == old { f.insts[id].b = new }
		if f.insts[id].c == old { f.insts[id].c = new }
	}
	for id in 0 .. f.phis.len {
		for i, input in f.phis[id].inputs {
			if input.value == old { f.phis[id].inputs[i] = PhiInput{input.pred, new} }
		}
	}
	for bid in 0 .. f.blocks.len {
		if f.blocks[bid].term.cond == old { f.blocks[bid].term.cond = new }
		if f.blocks[bid].term.value == old { f.blocks[bid].term.value = new }
		for reg, value in f.blocks[bid].register_out {
			if value == old { f.blocks[bid].register_out[reg] = new }
		}
	}
	for sid in 0 .. f.calls.len {
		if f.calls[sid].indirect == old { f.calls[sid].indirect = new }
		for i, value in f.calls[sid].args { if value == old { f.calls[sid].args[i] = new } }
		for i, value in f.calls[sid].state { if value == old { f.calls[sid].state[i] = new } }
	}
	for sid in 0 .. f.effects.len {
		for i, value in f.effects[sid].state { if value == old { f.effects[sid].state[i] = new } }
	}
	for sid in 0 .. f.intrinsics.len {
		for i, value in f.intrinsics[sid].args {
			if value == old { f.intrinsics[sid].args[i] = new }
		}
	}
}

fn synthetic_address(f &Function) u64 {
	mut address := ~u64(0) - u64(f.blocks.len)
	for {
		mut found := false
		for block in f.blocks {
			if block.address == address {
				found = true
				break
			}
		}
		if !found { return address }
		address--
	}
	return 0
}

// Batch forwarding compresses chains once, including loop-edge phi operands.
pub fn resolve_all_copies(mut f Function) {
	mut reads := []RegisterRead{}
	resolve_copies_and_reads(mut f, mut reads)
}

fn resolve_copies_and_reads(mut f Function, mut reads []RegisterRead) {
	mut roots := []int{len: f.insts.len, init: -1}
	for id in 0 .. f.insts.len {
		if roots[id] >= 0 { continue }
		mut path := []int{}
		mut at := id
		for at >= 0 && at < f.insts.len && roots[at] < 0 && f.insts[at].op == .copy && path.len <= f.insts.len {
			path << at
			at = f.insts[at].a
		}
		if at < 0 || at >= f.insts.len { continue }
		if roots[at] >= 0 { at = roots[at] }
		roots[at] = at
		for value in path { roots[value] = at }
		roots[id] = at
	}
	for id in 0 .. f.insts.len {
		inst := f.insts[id]
		if inst.a >= 0 { f.insts[id].a = roots[inst.a] }
		if inst.b >= 0 { f.insts[id].b = roots[inst.b] }
		if inst.c >= 0 { f.insts[id].c = roots[inst.c] }
	}
	for id in 0 .. f.phis.len {
		for i, input in f.phis[id].inputs {
			f.phis[id].inputs[i] = PhiInput{input.pred, roots[input.value]}
		}
	}
	for bid in 0 .. f.blocks.len {
		term := f.blocks[bid].term
		if term.cond >= 0 { f.blocks[bid].term.cond = roots[term.cond] }
		if term.value >= 0 { f.blocks[bid].term.value = roots[term.value] }
		for i, value in f.blocks[bid].register_out {
			if value >= 0 { f.blocks[bid].register_out[i] = roots[value] }
		}
	}
	for sid in 0 .. f.calls.len {
		if f.calls[sid].indirect >= 0 { f.calls[sid].indirect = roots[f.calls[sid].indirect] }
		for i, value in f.calls[sid].args { f.calls[sid].args[i] = roots[value] }
		for i, value in f.calls[sid].state {
			if value >= 0 { f.calls[sid].state[i] = roots[value] }
		}
	}
	for sid in 0 .. f.effects.len {
		for i, value in f.effects[sid].state {
			if value >= 0 { f.effects[sid].state[i] = roots[value] }
		}
	}
	for sid in 0 .. f.intrinsics.len {
		for i, value in f.intrinsics[sid].args { f.intrinsics[sid].args[i] = roots[value] }
	}
	for i in 0 .. reads.len {
		value := reads[i].value
		if value >= 0 { reads[i].value = roots[value] }
	}
	for id in 0 .. f.insts.len { if f.insts[id].op == .copy { f.insts[id].op = .nop } }
}
