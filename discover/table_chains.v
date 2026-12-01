// SPDX-License-Identifier: MIT
// fd-discover/explore.rs: sole-predecessor chains, must facts and split proofs.
module discover

import image
import math.bits

enum ChainExit {
	plain
	taken
	not_taken
}

struct ChainBlock {
	block int
	exit  ChainExit
}

fn predecessors(f &Function) [][]int {
	mut out := [][]int{len: f.blocks.len}
	for bi, block in f.blocks {
		for edge in block.edges {
			to := f.block_at(edge.target) or { continue }
			if bi !in out[to] { out[to] << bi }
		}
	}
	return out
}

fn exit_into(block &Block, target u64) ChainExit {
	if block.end != .branch || block.edges.len != 2 { return .plain }
	if block.edges[0].target == block.edges[1].target { return .plain }
	return if block.edges[0].target == target { ChainExit.taken } else { ChainExit.not_taken }
}

fn table_chain(f &Function, preds &[][]int, at int) []ChainBlock {
	mut chain := [ChainBlock{ block: at }]
	mut current := at
	mut count := f.blocks[at].end_address - f.blocks[at].address
	for chain.len < 16 && f.blocks[current].address != f.address && preds[current].len == 1 {
		pred := preds[current][0]
		mut cycle := false
		for item in chain { if item.block == pred { cycle = true } }
		if cycle { break }
		block := &f.blocks[pred]
		count += block.end_address - block.address
		if count > 2048 { break }
		chain.insert(0, ChainBlock{ block: pred, exit: exit_into(block, f.blocks[current].address) })
		current = pred
	}
	return chain
}

fn meet_fact(a RegFact, b RegFact) RegFact {
	if a == b { return a }
	a_bits := match a.kind {
		.constant { 64 - bits.leading_zeros_64(a.value) }
		.zero_extended { a.bits }
		.unknown { 64 }
	}
	b_bits := match b.kind {
		.constant { 64 - bits.leading_zeros_64(b.value) }
		.zero_extended { b.bits }
		.unknown { 64 }
	}
	width := if a_bits > b_bits { a_bits } else { b_bits }
	return if width < 64 { RegFact{ kind: .zero_extended, bits: width } } else { RegFact{} }
}

fn register_facts(f &Function, win64 bool) [][16]RegFact {
	mut states := [][16]RegFact{len: f.blocks.len}
	entry := f.block_at(f.address) or { return states }
	mut reached := []bool{len: f.blocks.len}
	reached[entry] = true
	mut work := [entry]
	for work.len > 0 {
		bi := work.pop()
		mut out := states[bi]
		for id in f.blocks[bi].instructions {
			ins := &f.instructions[id]
			if ins.flow in [.call, .indirect_call] {
				for root in 0 .. 16 { if !call_preserves(root, win64) { out[root] = RegFact{} } }
				continue
			}
			for root in 0 .. 16 {
				if !ins.write_regs.contains(root) { continue }
				mut always := true
				for op in ins.operands {
					if op.kind == .reg && op.reg.root() == root && op.conditional_write {
						always = false
					}
				}
				out[root] = if always { written_fact(ins, root) } else { RegFact{} }
			}
		}
		for edge in f.blocks[bi].edges {
			to := f.block_at(edge.target) or { continue }
			mut next := out
			if reached[to] {
				for root in 0 .. 16 { next[root] = meet_fact(states[to][root], out[root]) }
			}
			if !reached[to] || states[to] != next {
				states[to] = next
				reached[to] = true
				work << to
			}
		}
	}
	return states
}

fn prove_with(img &image.Image, ctx &DiscoveryContext, f &Function, chain &[]ChainBlock, facts [16]RegFact, candidate bool, unproven bool) JumpProof {
	mut machine := TableMachine{ nodes: [ValueNode{}], reg_facts: facts, win64: img.abi == .win64 }
	mut target := -1
	mut jump := u64(0)
	for ci, link in chain {
		block := &f.blocks[link.block]
		for ii, id in block.instructions {
			ins := &f.instructions[id]
			last := ii == block.instructions.len - 1
			if last && ci == chain.len - 1 {
				if ins.flow != .indirect_jump || ins.visible_count == 0 { return JumpProof{} }
				target = machine.operand(&ins.operands[0], ins.address)
				jump = ins.address
			} else if last && ins.flow == .conditional_jump {
				if link.exit != .plain { machine.guard(ins, link.exit == .taken) }
			} else if !(last && ins.flow == .jump) {
				machine.step(ins)
			}
		}
	}
	if target < 0 || machine.overflow { return JumpProof{} }
	return classify_table(&machine, img, ctx, f, target, jump, candidate, unproven)
}

fn prove_chain(img &image.Image, ctx &DiscoveryContext, f &Function, chain &[]ChainBlock, candidate bool, unproven bool) JumpProof {
	mut proof := prove_with(img, ctx, f, chain, [16]RegFact{}, candidate, unproven)
	needs := if proof.kind == .unresolved {
		proof.needs
	} else if proof.kind == .table && !proof.table.bound_proven && f.blocks.len <= 4000 {
		proof.table.needs
	} else {
		u32(0)
	}
	if needs == 0 || f.blocks.len > 200000 || chain.len == 0 { return proof }
	states := register_facts(f, img.abi == .win64)
	mut facts := states[chain[0].block]
	mut useful := false
	for reg in 0 .. 16 {
		if needs & (u32(1) << reg) != 0 && facts[reg].kind != .unknown { useful = true }
	}
	if useful {
		with_facts := prove_with(img, ctx, f, chain, facts, candidate, unproven)
		if proof.kind == .unresolved || (with_facts.kind == .table && with_facts.table.bound_proven) {
			proof = with_facts.clone()
		}
	}
	if img.format == .pe && proof.kind == .unresolved {
		for reg in 0 .. 16 {
			if reg == 4 || needs & (u32(1) << reg) == 0 || facts[reg].kind != .unknown { continue }
			mut assumed := facts
			assumed[reg] = RegFact{ kind: .constant, value: img.image_base }
			mut possible := prove_with(img, ctx, f, chain, assumed, candidate, unproven)
			if possible.kind == .table && possible.table.bound_proven && possible.table.encoding.size == 4 && possible.table.encoding.base == img.image_base {
				possible.table.bound_proven = false
				return possible
			}
		}
	}
	return proof
}

fn compatible_tables(short &JumpTable, long &JumpTable) bool {
	if short.address != long.address || short.load != long.load || short.encoding != long.encoding || short.targets.len > long.targets.len {
		return false
	}
	for i, target in short.targets { if target != long.targets[i] { return false } }
	return true
}

fn prove_jump(img &image.Image, ctx &DiscoveryContext, f &Function, at int, candidate bool, unproven bool) JumpProof {
	if img.arch == .aarch64 { return arm64_prove_jump(img, ctx, f, at, candidate, unproven) }
	preds := predecessors(f)
	chain := table_chain(f, &preds, at)
	own := [ChainBlock{ block: at }]
	quick := prove_with(img, ctx, f, &own, [16]RegFact{}, candidate, unproven)
	if quick.kind == .constant || (quick.kind == .unresolved && quick.settled) { return quick }
	proof := prove_chain(img, ctx, f, &chain, candidate, unproven)
	if proof.kind == .table && proof.table.bound_proven { return proof }
	if chain.len == 0 { return proof }
	top := chain[0].block
	if f.blocks[top].address == f.address || preds[top].len < 2 || preds[top].len > 4 {
		return proof
	}
	mut best := JumpProof{}
	for pred in preds[top] {
		mut path := table_chain(f, &preds, pred)
		for item in path {
			for part in chain { if item.block == part.block { return proof } }
		}
		if path.len == 0 { return proof }
		path[path.len - 1] = ChainBlock{ block: pred, exit: exit_into(&f.blocks[pred], f.blocks[top].address) }
		path << chain
		one := prove_chain(img, ctx, f, &path, candidate, unproven)
		if one.kind != .table || !one.table.bound_proven { return proof }
		if best.kind == .unresolved {
			best = one.clone()
			continue
		}
		if one.table.targets.len > best.table.targets.len {
			if !compatible_tables(&best.table, &one.table) { return proof }
			best = one.clone()
		} else if !compatible_tables(&one.table, &best.table) {
			return proof
		}
	}
	return best
}
