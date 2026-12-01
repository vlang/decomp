// SPDX-License-Identifier: MIT
// fd-discover/driver.rs: weak fragments, shared tails, and noreturn fixed points.
module discover

import image

fn (mut d DiscoveryDriver) drop_entries_in_tables() bool {
	mut dead := map[u64]string{}
	for i, seed in d.seeds {
		if !seed.alive || !seed.explored { continue }
		for table in d.functions[i].tables {
			if !table.bound_proven { continue }
			for range in table.extents {
				for entry, _ in d.ctx.entries {
					if entry >= range.start && entry < range.end && entry !in d.ctx.strong {
						dead[entry] = if table.asserted {
							'an analyst asserted jump table: ${table.assertion}'
						} else {
							'a proven jump table'
						}
					}
				}
			}
		}
	}
	for entry, evidence in dead {
		d.seeds[d.by_entry[entry]].alive = false
		d.ctx.entries.delete(entry)
		d.diagnostics << '0x${entry:x}: weak entry lies inside ${evidence}'
	}
	return dead.len > 0
}

struct Incoming {
mut:
	owner    int = -1
	direct   bool
	table    bool
	on_frame bool
}

fn (d &DiscoveryDriver) behalf(id int) int {
	mut entry := d.seeds[id].address
	for _ in 0 .. 64 {
		if entry !in d.ctx.chain_roots { break }
		entry = d.ctx.chain_roots[entry]
	}
	if entry in d.by_entry && d.seeds[d.by_entry[entry]].alive { return d.by_entry[entry] }
	return id
}

fn (mut d DiscoveryDriver) merge_fragments(img &image.Image) bool {
	mut incoming := map[u64]Incoming{}
	for id, seed in d.seeds {
		if !seed.alive || !seed.explored { continue }
		owner := d.behalf(id)
		for exit in d.functions[id].exits {
			target := exit.target
			if (target !in d.ctx.entries || target in d.ctx.strong) && target !in d.ctx.parts {
				continue
			}
			mut edge := incoming[target] or { Incoming{} }
			edge.owner = if edge.owner == -1 || edge.owner == owner { owner } else { -2 }
			edge.direct = true
			edge.on_frame = edge.on_frame || (exit.depth != unknown_depth && exit.depth != 0)
			incoming[target] = edge
		}
		for target in d.functions[id].blocked {
			mut edge := incoming[target] or { Incoming{} }
			edge.owner = if edge.owner == -1 || edge.owner == owner { owner } else { -2 }
			edge.table = true
			incoming[target] = edge
		}
	}
	mut revive := []u64{}
	for target, _ in d.ctx.parts {
		if target !in incoming { continue }
		owner := incoming[target].owner
		if owner == -2 || (owner >= 0 && d.ctx.foreign_part(target, d.seeds[owner].address)) {
			revive << target
		}
	}
	if revive.len > 0 {
		empty := ''
		for target in revive {
			d.add(img, target, &empty, 'shared tail', .hinted)
			d.seeds[d.by_entry[target]].shared = true
		}
		return true
	}
	mut merges := map[u64]int{}
	for target, edge in incoming {
		if edge.owner < 0 || target !in d.by_entry || target in d.ctx.parts { continue }
		id := d.by_entry[target]
		seed := &d.seeds[id]
		if !seed.alive || seed.evidence == .strong || id == edge.owner || d.seeds[edge.owner].stage > seed.stage {
			continue
		}
		if seed.evidence == .hinted && !edge.table && (seed.shared || (!edge.on_frame && !d.functions[id].underflow)) {
			continue
		}
		if !edge.table && (target in d.pointer_targets || target in d.code_refs) { continue }
		merges[target] = edge.owner
	}
	// A table blocked by several fragments is useful only when every one can merge.
	for target, owner in merges.clone() {
		if incoming[target].direct { continue }
		for blocked in d.functions[owner].blocked {
			if blocked !in merges || merges[blocked] != owner {
				merges.delete(target)
				break
			}
		}
	}
	for target, owner in merges {
		id := d.by_entry[target]
		d.seeds[id].alive = false
		d.ctx.entries.delete(target)
		d.ctx.parts[target] = d.seeds[owner].address
		if target !in d.ctx.entry_depth { d.ctx.entry_depth[target] = unknown_depth }
		d.seeds[owner].dirty = true
		d.stats.merged_fragments++
	}
	return merges.len > 0
}

struct OwnedRange {
	start u64
	end   u64
	owner int
}

fn (mut d DiscoveryDriver) split_shared(img &image.Image) bool {
	mut ranges := []OwnedRange{}
	for id, seed in d.seeds {
		if seed.alive && seed.explored && !d.functions[id].overlap {
			for b in d.functions[id].blocks {
				ranges << OwnedRange{ start: b.address, end: b.end_address, owner: id }
			}
		}
	}
	ranges.sort(a.start < b.start)
	mut overlaps := []CodeRange{}
	mut sharers := map[int]bool{}
	for i, a in ranges {
		for j := i + 1; j < ranges.len && ranges[j].start < a.end; j++ {
			b := ranges[j]
			if a.owner == b.owner { continue }
			overlaps << CodeRange{ start: b.start, end: if a.end < b.end { a.end } else { b.end } }
			sharers[a.owner] = true
			sharers[b.owner] = true
		}
	}
	if overlaps.len == 0 { return false }
	normalize_ranges(mut overlaps)
	mut heads := map[u64]bool{}
	for id, _ in sharers {
		for bi in 0 .. d.functions[id].blocks.len {
			b := &d.functions[id].blocks[bi]
			mut lo := 0
			mut hi := overlaps.len
			for lo < hi {
				mid := lo + (hi - lo) / 2
				if overlaps[mid].start <= b.address { lo = mid + 1 } else { hi = mid }
			}
			for i := lo; i < overlaps.len && overlaps[i].start < b.end_address; i++ {
				heads[overlaps[i].start] = true
			}
			if _ := range_at(&overlaps, b.end_address - 1) { continue }
			for edge in b.edges {
				if _ := range_at(&overlaps, edge.target) {
					if edge.target != d.seeds[id].address { heads[edge.target] = true }
				}
			}
		}
	}
	mut ordered := heads.keys()
	ordered.sort()
	mut veto := []CodeRange{}
	for id, _ in sharers {
		mut misaligned := false
		for bi in 0 .. d.functions[id].blocks.len {
			f := &d.functions[id]
			b := &f.blocks[bi]
			mut pos := 0
			first := first_entry_at_or_after(&ordered, b.address)
			for i := first; i < ordered.len && ordered[i] < b.end_address; i++ {
				head := ordered[i]
				for pos < b.instructions.len && f.instructions[b.instructions[pos]].address < head {
					pos++
				}
				if pos == b.instructions.len || f.instructions[b.instructions[pos]].address != head {
					misaligned = true
					break
				}
			}
			if misaligned { break }
		}
		if misaligned {
			d.functions[id].overlap = true
			d.diagnostics << '0x${d.seeds[id].address:x}: instructions overlap another function at different boundaries'
			for bi in 0 .. d.functions[id].blocks.len {
				b := &d.functions[id].blocks[bi]
				veto << CodeRange{ start: b.address, end: b.end_address }
			}
		}
	}
	normalize_ranges(mut veto)
	empty := ''
	mut added := false
	for head in ordered {
		if _ := range_at(&veto, head) { continue }
		if d.add(img, head, &empty, 'shared tail', .hinted) { added = true }
		if head in d.by_entry { d.seeds[d.by_entry[head]].shared = true }
		if head !in d.ctx.entry_depth { d.ctx.entry_depth[head] = d.ctx.outside_depth(head) }
	}
	if added {
		for id, _ in sharers { if !d.functions[id].overlap { d.seeds[id].dirty = true } }
	}
	return added
}

fn may_return(f &Function, ctx &DiscoveryContext) bool {
	entry := f.block_at(f.address) or { return true }
	mut seen := []bool{len: f.blocks.len}
	seen[entry] = true
	mut work := [entry]
	for work.len > 0 {
		bi := work.pop()
		block := &f.blocks[bi]
		mut cut := false
		for call in f.calls {
			if call.address < block.address || call.address >= block.end_address {
				continue
			}
			if call.return_asserted {
				if call.noreturn {
					cut = true
				} else if call.tail {
					return true
				}
				continue
			}
			if call.tail { continue }
			if call.heuristic { return true }
			if call.noreturn || call.target == f.address || (call.target != 0 && call.target in ctx.noreturn) || (call.slot != 0 && call.slot in ctx.noreturn) {
				cut = true
			}
		}
		if cut || block.end == .noreturn { continue }
		if block.end in [.ret, .invalid] || block.unknown_flow { return true }
		if block.end == .trap {
			if block.trap_returns { return true }
			continue
		}
		if block.override_targets && !block.targets_complete { return true }
		if block.end == .indirect_jump && block.table < 0 && !block.override_targets { return true }
		if block.table >= 0 && !f.tables[block.table].bound_proven { return true }
		if block.end == .tail_call && block.edges.len == 0 {
			mut known := false
			for call in f.calls {
				if call.tail && call.address >= block.address && call.address < block.end_address && !call.heuristic && (call.noreturn || (call.target != 0 && (call.target == f.address || call.target in ctx.noreturn)) || (call.slot != 0 && call.slot in ctx.noreturn)) {
					known = true
				}
			}
			if !known { return true }
		}
		for edge in block.edges {
			if to := f.block_at(edge.target) {
				if !seen[to] {
					seen[to] = true
					work << to
				}
			} else if edge.target != f.address && edge.target !in ctx.noreturn {
				return true
			}
		}
	}
	return false
}

fn unwinder_may_enter(f &Function, ctx &DiscoveryContext) bool {
	if ctx.unwind_unreliable && f.calls.len > 0 { return true }
	for b in f.blocks {
		if _ := range_boundary(&ctx.handlers, b.address, b.end_address) { return true }
	}
	return false
}

fn (mut d DiscoveryDriver) infer_noreturn() bool {
	mut proven := map[u64]bool{}
	for {
		mut round := []u64{}
		for i, seed in d.seeds {
			if !seed.alive || !seed.explored || seed.address in d.ctx.noreturn || seed.address in d.ctx.returning {
				continue
			}
			if !may_return(&d.functions[i], &d.ctx) && !unwinder_may_enter(&d.functions[i], &d.ctx) {
				round << seed.address
			}
		}
		if round.len == 0 { break }
		for address in round {
			d.ctx.noreturn[address] = true
			proven[address] = true
		}
	}
	mut changed := false
	for i, seed in d.seeds {
		if !seed.alive || !seed.explored { continue }
		for call in d.functions[i].calls {
			if !call.tail && !call.noreturn && call.target in proven {
				d.seeds[i].dirty = true
				changed = true
			}
		}
	}
	return changed
}
