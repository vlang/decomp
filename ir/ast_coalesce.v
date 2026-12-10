// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-emit/lower/coalesce: merge noninterfering edge-copy storage. Immutable
// value IDs stay distinct, so a copy_in snapshots its value before later writes.
module ir

pub struct CoalesceStats {
pub mut:
	candidates int
	merged     int
	skipped    bool
}

fn coalesce_root(parents &[]int, id int) int {
	mut root := id
	for parents[root] != root { root = parents[root] }
	return root
}

struct LocalGroups {
mut:
	parents   []int
	members   [][]u64
	conflicts [][]u64
}

fn (mut groups LocalGroups) join(first int, second int) bool {
	if first == second { return false }
	for word, conflict in groups.conflicts[first] {
		if conflict & groups.members[second][word] != 0 { return false }
	}
	groups.parents[second] = first
	for i in 0 .. groups.members[first].len {
		groups.members[first][i] |= groups.members[second][i]
		groups.conflicts[first][i] |= groups.conflicts[second][i]
	}
	return true
}

pub fn coalesce_locals(mut f Function) CoalesceStats {
	n := f.local_bits.len
	mut stats := CoalesceStats{ candidates: n }
	if n < 2 { return stats }
	words := (n + 63) / 64
	cfg := control_flow(&f)
	// The text already exposes unreachable code explicitly. Avoid joining its
	// storage with the reachable component, whose entry initializes no locals.
	if n > 4096 || cfg.order.len != f.blocks.len || u64(words) * u64(f.blocks.len * 4 + n * 2) > 16777216 {
		stats.skipped = true
		return stats
	}
	mut uses := [][]u64{len: f.blocks.len, init: []u64{len: words}}
	mut defs := uses.clone()
	mut live_in := uses.clone()
	mut live_out := uses.clone()
	mut candidates := [][2]int{}
	for block, body in f.blocks {
		for id in body.instructions {
			inst := f.insts[id]
			if inst.op !in [.copy_in, .copy_out] { continue }
			local := int(inst.imm)
			mask := u64(1) << (local % 64)
			if inst.op == .copy_in {
				uses[block][local / 64] |= mask & ~defs[block][local / 64]
			} else {
				defs[block][local / 64] |= mask
				mut value := inst.a
				for _ in 0 .. 16 {
					if value < 0 || value >= f.insts.len { break }
					x := f.insts[value]
					if x.op == .copy && x.bits == inst.bits {
						value = x.a
						continue
					}
					if x.op == .copy_in && x.bits == inst.bits && int(x.imm) != local {
						candidates << [local, int(x.imm)]!
					}
					break
				}
			}
		}
	}
	mut pending := cfg.order.clone()
	mut queued := []bool{len: f.blocks.len, init: true}
	budget := if f.insts.len * 32 > 65536 { f.insts.len * 32 } else { 65536 }
	mut steps := 0
	for pending.len > 0 {
		block := pending.pop()
		queued[block] = false
		steps++
		if steps > budget {
			stats.skipped = true
			return stats
		}
		mut incoming := uses[block].clone()
		mut outgoing := []u64{len: words}
		for successor in cfg.successors[block] {
			for word in 0 .. words { outgoing[word] |= live_in[successor][word] }
		}
		for word in 0 .. words { incoming[word] |= outgoing[word] & ~defs[block][word] }
		live_out[block] = outgoing.clone()
		if incoming == live_in[block] { continue }
		live_in[block] = incoming.clone()
		for pred in cfg.predecessors[block] {
			if !queued[pred] {
				queued[pred] = true
				pending << pred
			}
		}
	}
	mut interference := [][]u64{len: n, init: []u64{len: words}}
	for block, body in f.blocks {
		mut live := live_out[block].clone()
		for pos := body.instructions.len - 1; pos >= 0; pos-- {
			inst := f.insts[body.instructions[pos]]
			if inst.op !in [.copy_in, .copy_out] { continue }
			local := int(inst.imm)
			if inst.op == .copy_in {
				live[local / 64] |= u64(1) << (local % 64)
				continue
			}
			live[local / 64] &= ~(u64(1) << (local % 64))
			for other in 0 .. n {
				if live[other / 64] & (u64(1) << (other % 64)) != 0 {
					interference[local][other / 64] |= u64(1) << (other % 64)
					interference[other][local / 64] |= u64(1) << (local % 64)
				}
			}
		}
	}
	mut groups := LocalGroups{
		parents:   []int{len: n, init: index}
		members:   [][]u64{len: n, init: []u64{len: words}}
		conflicts: interference
	}
	for i in 0 .. n { groups.members[i][i / 64] = u64(1) << (i % 64) }
	for pair in candidates {
		a := coalesce_root(&groups.parents, pair[0])
		b := coalesce_root(&groups.parents, pair[1])
		if f.local_bits[a] == f.local_bits[b] && groups.join(a, b) { stats.merged++ }
	}
	// Prefer actual copies, then share same-width edge storage across
	// disjoint live ranges. SSA values and their source identities stay separate.
	mut widths := map[int][]int{}
	for local in 0 .. n {
		if groups.parents[local] != local { continue }
		bits := f.local_bits[local]
		mut reused := false
		for other in widths[bits] {
			if groups.join(other, local) {
				stats.merged++
				reused = true
				break
			}
		}
		if !reused { widths[bits] << local }
	}
	if stats.merged == 0 { return stats }
	mut new_ids := []int{len: n, init: -1}
	mut new_bits := []int{}
	for local in 0 .. n {
		root := coalesce_root(&groups.parents, local)
		if new_ids[root] < 0 {
			new_ids[root] = new_bits.len
			new_bits << f.local_bits[root]
		}
	}
	for id in 0 .. f.insts.len {
		if f.insts[id].op in [.copy_in, .copy_out] {
			f.insts[id].imm = u64(new_ids[coalesce_root(&groups.parents, int(f.insts[id].imm))])
		}
	}
	f.local_bits = new_bits.clone()
	return stats
}
