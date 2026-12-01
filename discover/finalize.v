// SPDX-License-Identifier: MIT
// fd-discover/finalize.rs/program.rs: deterministic owned output and call graph.
module discover

import image

fn edge_compare(a &CallEdge, b &CallEdge) int {
	if a.caller != b.caller { return if a.caller < b.caller { -1 } else { 1 } }
	if a.callee != b.callee { return if a.callee < b.callee { -1 } else { 1 } }
	return int(a.tail) - int(b.tail)
}

fn finish_program(img &image.Image, mut d DiscoveryDriver) Program {
	d.freeze()
	mut p := Program{ diagnostics: d.diagnostics.clone(), stats: d.stats, functions: []Function{cap: d.functions.len} }
	for d.functions.len > 0 {
		// Functions and seeds share indices. Pop each graph to transfer ownership.
		mut f := d.functions.pop()
		id := d.functions.len
		if !d.seeds[id].alive { continue }
		address := d.seeds[id].address
		// Keep an invalid explicit seed reviewable, while confidence and flags
		// expose that no instruction could be recovered there.
		f.address = address
		f.evidence = d.seeds[id].evidence
		f.stage = d.seeds[id].stage
		f.noreturn = address in d.ctx.noreturn
		f.confidence = if f.stage >= 3 {
			Confidence.low
		} else if f.stage == 2 || d.seeds[id].source in ['shared tail', 'tail target (likely)'] {
			Confidence.medium
		} else {
			Confidence.high
		}
		for funclet in img.funclets {
			if funclet.address == address {
				f.funclet_parent = funclet.parent
				f.funclet_kind = funclet.kind.str()
			}
		}
		p.functions << f
	}
	p.functions.sort(a.address < b.address)
	mut incoming := []bool{len: p.functions.len}
	for i in 0 .. p.functions.len {
		f := &p.functions[i]
		p.stats.functions++
		p.stats.blocks += u64(f.blocks.len)
		for bi in 0 .. f.blocks.len { p.stats.instructions += u64(f.blocks[bi].instructions.len) }
		if f.noreturn { p.stats.noreturn_functions++ }
		if f.import_thunk { p.stats.import_thunks++ }
		p.stats.jump_tables += f.tables.len
		for table in f.tables {
			if !table.bound_proven || table.asserted { p.stats.jump_tables_unproven++ }
			if table.asserted { p.stats.jump_tables_asserted++ }
		}
		p.stats.unresolved_table_like += f.unresolved_table_like
		p.stats.unresolved_other += f.unresolved_other
		for ci in 0 .. f.calls.len {
			call := &f.calls[ci]
			if !call.tail { p.stats.call_sites++ }
			if call.heuristic { p.stats.calls_cut++ }
			if call.tail && call.target == 0 && call.slot == 0 { p.stats.indirect_tail_calls++ }
			if call.import_index >= 0 {
				p.import_sites << ImportSite{ address: call.address, import_index: call.import_index }
			}
			if callee := p.function_at(call.target) {
				incoming[callee] = true
				p.call_edges << CallEdge{ caller: i, callee: callee, tail: call.tail }
				if p.functions[callee].import_thunk && p.functions[callee].calls.len > 0 {
					index := p.functions[callee].calls[0].import_index
					p.import_sites << ImportSite{ address: call.address, import_index: index }
				}
			}
			for target in call.targets {
				if callee := p.function_at(target) {
					incoming[callee] = true
					p.call_edges << CallEdge{ caller: i, callee: callee, tail: call.tail }
				}
			}
		}
		for exit in f.exits {
			p.stats.tail_exits++
			if exit.depth == unknown_depth {
				p.stats.exits_depth_unknown++
			} else if exit.depth != 0 {
				p.stats.exits_on_frame++
			}
			if callee := p.function_at(exit.target) {
				incoming[callee] = true
				p.call_edges << CallEdge{ caller: i, callee: callee, tail: true }
			}
		}
	}
	p.call_edges.sort_with_compare(edge_compare)
	mut edges := []CallEdge{}
	for edge in p.call_edges { if edges.len == 0 || edges.last() != edge { edges << edge } }
	p.call_edges = edges
	p.import_sites.sort(a.address < b.address)
	mut sites := []ImportSite{}
	for site in p.import_sites {
		if sites.len == 0 || sites.last().address != site.address { sites << site }
	}
	p.import_sites = sites
	p.stats.import_sites = u64(p.import_sites.len)
	for i in 0 .. p.functions.len {
		if p.functions[i].source == 'call' && !incoming[i] { p.functions[i].confidence = .low }
	}
	coverage(img, &d, mut p.stats)
	p.diagnostics.sort()
	return p
}

fn coverage(img &image.Image, d &DiscoveryDriver, mut stats Stats) {
	for range in d.ctx.code { stats.code_bytes += range.end - range.start }
	stats.bytes_in_functions = d.ctx.frozen.count()
	for gap in d.gaps() {
		mut at := gap.start
		for at < gap.end {
			if range := range_at(&d.ctx.data, at) {
				stop := if range.end < gap.end { range.end } else { gap.end }
				stats.bytes_data += stop - at
				at = stop
				continue
			}
			padding := padding_len(img, at, gap.end)
			if padding > 0 {
				stats.bytes_padding += u64(padding)
				at += u64(padding)
				continue
			}
			len := if ins := decode_at(img, at) {
				if ins.next_address() <= gap.end { ins.length } else { 1 }
			} else {
				1
			}
			if _ := range_at(&d.ctx.hints, at) {
				stats.bytes_unreached += u64(len)
			} else if d.dead.get(at) {
				stats.bytes_unreachable += u64(len)
			} else {
				stats.bytes_unexplained += u64(len)
			}
			at += u64(len)
		}
	}
	explained := stats.bytes_in_functions + stats.bytes_padding + stats.bytes_data + stats.bytes_unreached + stats.bytes_unreachable + stats.bytes_unexplained
	if stats.code_bytes > explained { stats.bytes_linker_stubs = stats.code_bytes - explained }
}

fn digest(h u64, value u64) u64 { return ((h << 5) | (h >> 59)) ^ value }

pub fn (p &Program) fingerprint() u64 {
	mut h := u64(0x243f6a8885a308d3)
	for range in p.analysis_ranges {
		h = digest(h, range.start)
		h = digest(h, range.end)
		h = digest(h, u64(range.code))
	}
	for f in p.functions {
		h = digest(h, f.address) * u64(0x517cc1b727220a95)
		h = digest(h, u64(f.stage) | (u64(f.evidence) << 8) | (u64(f.noreturn) << 16))
		for c in f.name.bytes() { h = digest(h, c) }
		for b in f.blocks {
			h = digest(h, b.address)
			h = digest(h, b.end_address)
			h = digest(h, u64(b.end))
			h = digest(h, u64(b.override_targets) | (u64(b.targets_complete) << 1))
			for edge in b.edges { h = digest(h, edge.target) }
		}
		for c in f.calls {
			h = digest(h, c.address)
			h = digest(h, c.target)
			h = digest(h, c.slot)
			h = digest(h, u64(c.asserted) | (u64(c.targets_complete) << 1) | (u64(c.return_asserted) << 2) | (u64(c.noreturn) << 3) | (u64(c.return_site_asserted) << 4))
			for target in c.targets { h = digest(h, target) }
		}
		for t in f.tables {
			h = digest(h, t.address)
			h = digest(h, t.load)
			h = digest(h, t.encoding.base)
			h = digest(h, u64(t.bound_proven))
			for target in t.targets { h = digest(h, target) }
		}
	}
	return h
}
