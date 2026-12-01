// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Transactional CFG edits adapted from fd-opt/src/undo.rs. Only changed arena
// entries are copied; rollback also truncates objects created by the trial.
module ir

struct ControlUndo {
mut:
	inst_count      int
	block_count     int
	phi_count       int
	call_count      int
	effect_count    int
	intrinsic_count int
	insts           map[int]Inst
	blocks          map[int]Block
	phis            map[int]Phi
}

fn control_checkpoint(f &Function) ControlUndo {
	return ControlUndo{ inst_count: f.insts.len, block_count: f.blocks.len, phi_count: f.phis.len, call_count: f.calls.len, effect_count: f.effects.len, intrinsic_count: f.intrinsics.len }
}

fn (mut log ControlUndo) instruction(f &Function, id int) {
	if id < log.inst_count && id !in log.insts { log.insts[id] = f.insts[id] }
}

fn (mut log ControlUndo) block(f &Function, id int) {
	if id < log.block_count && id !in log.blocks { log.blocks[id] = f.blocks[id].clone() }
}

fn (mut log ControlUndo) phi(f &Function, index int) {
	if index < log.phi_count && index !in log.phis { log.phis[index] = f.phis[index].clone() }
}

fn (log &ControlUndo) rollback(mut f Function) {
	for id, value in log.insts { f.insts[id] = value }
	for id, value in log.blocks { f.blocks[id] = value.clone() }
	for id, value in log.phis { f.phis[id] = value.clone() }
	f.insts.trim(log.inst_count)
	f.blocks.trim(log.block_count)
	f.phis.trim(log.phi_count)
	f.calls.trim(log.call_count)
	f.effects.trim(log.effect_count)
	f.intrinsics.trim(log.intrinsic_count)
}

fn (mut log ControlUndo) absorb(other &ControlUndo) {
	for id, value in other.insts {
		if id < log.inst_count && id !in log.insts { log.insts[id] = value }
	}
	for id, value in other.blocks {
		if id < log.block_count && id !in log.blocks { log.blocks[id] = value.clone() }
	}
	for id, value in other.phis {
		if id < log.phi_count && id !in log.phis { log.phis[id] = value.clone() }
	}
}

fn instruction_owners(f &Function) []int {
	mut owners := []int{len: f.insts.len, init: -1}
	for bid, block in f.blocks {
		for id in block.instructions { if f.insts[id].op != .nop { owners[id] = bid } }
	}
	return owners
}

fn escaped_values(f &Function, owners &[]int) []bool {
	mut escapes := []bool{len: f.insts.len}
	for block, data in f.blocks {
		for id in data.instructions {
			i := f.insts[id]
			if i.op == .nop { continue }
			if i.op == .phi {
				for input in f.phis[int(i.imm)].inputs {
					if owners[input.value] != input.pred { escapes[input.value] = true }
				}
			} else {
				for value in f.value_operands(id) {
					if owners[value] != block { escapes[value] = true }
				}
			}
		}
		for value in [data.term.cond, data.term.value] {
			if value >= 0 && owners[value] != block { escapes[value] = true }
		}
		if data.term.kind in [.ret, .tail_call] {
			for value in data.register_out {
				if value >= 0 && owners[value] != block { escapes[value] = true }
			}
		}
	}
	return escapes
}

fn block_phis(f &Function, block int) []int {
	mut values := []int{}
	for id in f.blocks[block].instructions { if f.insts[id].op == .phi { values << id } }
	return values
}

fn phi_from(f &Function, phi int, predecessor int) ?int {
	for input in f.phis[int(f.insts[phi].imm)].inputs {
		if input.pred == predecessor { return input.value }
	}
	return none
}

fn replace_edge(mut f Function, edge int, target int, mut log ControlUndo) {
	block := edge / 2
	log.block(f, block)
	if edge % 2 == 0 {
		f.blocks[block].term.target = target
	} else {
		f.blocks[block].term.other = target
	}
}

fn edge_target(f &Function, edge int) int {
	return if edge % 2 == 0 {
		f.blocks[edge / 2].term.target
	} else {
		f.blocks[edge / 2].term.other
	}
}

fn block_edges(f &Function, block int) []int {
	term := f.blocks[block].term
	return match term.kind {
		.jump { [block * 2] }
		.branch { [block * 2, block * 2 + 1] }
		else { []int{} }
	}
}

fn set_phi_from(mut f Function, phi int, predecessor int, value int, mut log ControlUndo) {
	index := int(f.insts[phi].imm)
	log.phi(f, index)
	for j, input in f.phis[index].inputs {
		if input.pred == predecessor {
			f.phis[index].inputs[j] = PhiInput{predecessor, value}
			return
		}
	}
	f.phis[index].inputs << PhiInput{predecessor, value}
}

fn remove_phi_from(mut f Function, phi int, predecessor int, mut log ControlUndo) {
	index := int(f.insts[phi].imm)
	log.phi(f, index)
	for j, input in f.phis[index].inputs {
		if input.pred == predecessor {
			f.phis[index].inputs.delete(j)
			return
		}
	}
}
