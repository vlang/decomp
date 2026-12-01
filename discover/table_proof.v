// SPDX-License-Identifier: MIT
// fd-discover/x86_tables.rs: classify and validate complete jump-table proofs.
module discover

import image

enum ProofKind {
	unresolved
	constant
	table
}

struct JumpProof implements IClone {
mut:
	kind       ProofKind
	target     u64
	table      JumpTable
	table_like bool
	needs      u32
	settled    bool
	pointer    bool
	blocked    []u64
}

struct TableLoad {
	table   u64
	size    int
	index   int
	address u64
}

struct ExtendedLoad {
	load   TableLoad
	signed bool
}

fn (m &TableMachine) table_load(value int) ?TableLoad {
	n := m.node(value)
	if n.kind != .load || !n.view.valid || n.view.shift >= 32 || 1 << n.view.shift != n.size {
		return none
	}
	return TableLoad{ table: n.view.table, size: n.size, index: n.view.index, address: n.address }
}

fn (m &TableMachine) extended_load(value int) ?ExtendedLoad {
	n := m.node(value)
	if n.kind == .load { return ExtendedLoad{ load: m.table_load(value)? } }
	if n.kind in [.sext, .zext] {
		load := m.table_load(n.a)?
		if n.bits == load.size * 8 { return ExtendedLoad{ load: load, signed: n.kind == .sext } }
	}
	return none
}

fn read_table_entry(img &image.Image, table u64, size int, index u64) ?u64 {
	if size !in [1, 2, 4, 8] || index > (~u64(0) - table) / u64(size) { return none }
	address := table + index * u64(size)
	mapping := img.mapping_at(address)?
	if mapping.writable && !mapping.relro { return none }
	span := img.file_span(address)?
	if span.size < size { return none }
	mut value := u64(0)
	for i in 0 .. size { value |= u64(img.data[span.offset + i]) << (8 * i) }
	return value
}

fn read_table_pointer(img &image.Image, table u64, index u64) ?u64 {
	if index > (~u64(0) - table) / 8 { return none }
	return exact_pointer(img, table + index * 8, false)
}

fn (entry EntryEncoding) decode(value u64) u64 {
	bits := entry.size * 8
	raw := if entry.signed && bits < 64 {
		u64(i64(value << (64 - bits)) >> (64 - bits))
	} else {
		value & low_mask(bits)
	}
	return entry.base + (raw << entry.shift)
}

// Only loader-final data can replace a runtime table read with a selector.
pub fn (table &JumpTable) immutable_targets(img &image.Image) bool {
	if !table.bound_proven || table.extents.len != 1 || table.targets.len == 0 {
		return false
	}
	size := table.encoding.size
	if size !in [1, 2, 4, 8] || u64(table.targets.len) > (~u64(0) - table.address) / u64(size) {
		return false
	}
	for i, target in table.targets {
		raw := img.read_constant(table.address + u64(i) * u64(size), size * 8) or {
			return false
		}
		if table.encoding.decode(raw) != target { return false }
	}
	return true
}

fn (m &TableMachine) constant_entry(img &image.Image, value int) ?u64 {
	n := m.node(value)
	inner := if n.kind in [.sext, .zext] { n.a } else { value }
	load := m.node(inner)
	if load.kind != .load || load.size >= 8 { return none }
	affine := m.affine(load.a)?
	if affine.len != 0 { return none }
	raw := read_table_entry(img, affine.constant, load.size, 0)?
	bits := if n.kind in [.sext, .zext] && n.bits < load.size * 8 { n.bits } else { load.size * 8 }
	return if n.kind == .sext {
		u64(i64(raw << (64 - bits)) >> (64 - bits))
	} else {
		raw & low_mask(bits)
	}
}

fn may_hold_code_pointers(img &image.Image, address u64) bool {
	target := img.read_pointer(address) or { return false }
	if !img.is_executable(target) { return false }
	for section in img.sections {
		if address >= section.address && address - section.address < section.size {
			return section.kind in [.code, .readonly, .data]
		}
	}
	return img.sections.len == 0
}

fn (m &TableMachine) pointer_shape(img &image.Image, ctx &DiscoveryContext, value int) bool {
	if value in m.initial { return value != m.initial[4] }
	if value in m.returned { return true }
	n := m.node(value)
	if n.kind != .load || n.size != 8 { return false }
	if load := m.table_load(value) {
		mut functions := 0
		for i in 0 .. 8 {
			if u64(i * 8) > ~u64(0) - load.table { return false }
			target := img.read_pointer(load.table + u64(i * 8)) or { return false }
			if target == 0 { continue }
			if target in ctx.strong || (target in ctx.entries && target !in ctx.entry_depth) {
				functions++
			} else {
				return false
			}
		}
		return functions > 0
	}
	affine := m.affine(n.a) or { return false }
	if affine.len == 0 {
		if _ := img.mapping_at(affine.constant) { return true }
		return false
	}
	if affine.len == 1 {
		term := affine.terms[0]
		return term.shift == 0 && m.node(term.value).kind in [.symbol, .load] && !may_hold_code_pointers(img, affine.constant)
	}
	mut base := -1
	mut index := -1
	for i in 0 .. 2 {
		if affine.terms[i].shift == 0 { base = affine.terms[i].value }
		if affine.terms[i].shift == 3 { index = affine.terms[i].value }
	}
	if base < 0 || index < 0 || m.node(base).kind !in [.symbol, .load] || may_hold_code_pointers(img, affine.constant) {
		return false
	}
	if _ := m.bound(index) { return false }
	return true
}

fn (m &TableMachine) table_like(img &image.Image, value int, depth int) bool {
	if depth > 32 { return false }
	n := m.node(value)
	if n.kind in [.constant, .symbol] { return false }
	if n.kind == .sum {
		return m.table_like(img, n.a, depth + 1) || m.table_like(img, n.b, depth + 1)
	}
	if n.kind == .load {
		if load := m.table_load(value) {
			if _ := img.mapping_at(load.table) { return true }
		}
		return n.view.valid && m.table_like(img, n.view.index, depth + 1)
	}
	return m.table_like(img, n.a, depth + 1)
}

fn linear_boundary(img &image.Image, ctx &DiscoveryContext, entry u64, target u64) bool {
	if target < entry || target - entry >= 1 << 22 { return false }
	mut address := entry
	for address < target {
		ins := decode_context(img, ctx, address) or { return false }
		if ins.length == 0 { return false }
		address = ins.next_address()
	}
	return address == target
}

fn plausible_target(img &image.Image, ctx &DiscoveryContext, f &Function, target u64, strict bool, candidate bool) bool {
	if !ctx.is_code(img, target) || ctx.outside_function(f.address, target) || (candidate && ctx.frozen.get(target)) || ctx.foreign_part(target, f.address) {
		return false
	}
	if _ := range_at(&ctx.data, target) { return false }
	if strict {
		if target < f.address || target - f.address >= 1 << 22 { return false }
		for entry, _ in ctx.entries { if entry > f.address && entry <= target { return false } }
		if !linear_boundary(img, ctx, f.address, target) { return false }
	}
	if target != f.address && target in ctx.entries { return !strict && target !in ctx.strong }
	for ins in f.instructions {
		if ins.address == target { return true }
		if target > ins.address && target < ins.next_address() { return false }
	}
	_ := decode_context(img, ctx, target) or { return false }
	return true
}

fn classify_table(m &TableMachine, img &image.Image, ctx &DiscoveryContext, f &Function, target int, jump u64, candidate bool, unproven bool) JumpProof {
	n := m.node(target)
	mut settled := false
	if n.kind == .load && n.size == 8 && !n.view.valid {
		if affine := m.affine(n.a) { settled = affine.len == 1 && affine.terms[0].shift == 0 }
	}
	mut unresolved := JumpProof{ table_like: m.table_like(img, target, 0), needs: m.needs(target, 0), settled: settled, pointer: m.pointer_shape(img, ctx, target) }
	if n.kind == .constant { return JumpProof{ kind: .constant, target: n.value } }
	mut load := TableLoad{}
	mut encoding := EntryEncoding{}
	if n.kind == .load && n.size == 8 {
		if affine := m.affine(n.a) {
			if affine.len == 0 {
				if pointer := exact_pointer(img, affine.constant, false) {
					return JumpProof{ kind: .constant, target: pointer }
				}
				return unresolved
			}
		}
		load = m.table_load(target) or { return unresolved }
		encoding = EntryEncoding{ size: 8 }
	} else {
		affine := m.affine(target) or { return unresolved }
		if affine.len != 1 { return unresolved }
		term := affine.terms[0]
		if extended := m.extended_load(term.value) {
			if extended.load.size == 8 { return unresolved }
			load = extended.load
			encoding = EntryEncoding{ size: load.size, signed: extended.signed, shift: term.shift, base: affine.constant }
		} else {
			if value := m.constant_entry(img, term.value) {
				return JumpProof{ kind: .constant, target: affine.constant + (value << term.shift) }
			}
			return unresolved
		}
	}
	index_node := m.node(load.index)
	stripped := if index_node.kind == .zext { index_node.a } else { load.index }
	index_bound := m.bound(load.index) or { ValueBound{ max: ~u64(0) } }
	mut first := TableLoad{}
	mut two_level := false
	if first_load := m.table_load(stripped) {
		if !index_bound.guarded && first_load.size <= 2 {
			if _ := m.bound(first_load.index) {
				if mapping := img.mapping_at(first_load.table) {
					if !mapping.writable || mapping.relro {
						first = first_load
						two_level = true
					}
				}
			}
		}
	}
	selector := if two_level { first.index } else { load.index }
	mut bound := m.bound(selector) or { ValueBound{ max: ~u64(0) } }
	scan_capped := bound.max >= 65536
	if scan_capped {
		if bound.guarded || two_level || !unproven { return unresolved }
		bound = ValueBound{ max: 1023 }
	}
	mut table_end := ~u64(0)
	if !bound.guarded {
		for table in f.tables {
			if table.address > load.table && table.address < table_end { table_end = table.address }
		}
	}
	mut targets := []u64{}
	mut last_entry := u64(0)
	mut blocked := []u64{}
	for i := u64(0); i <= bound.max; i++ {
		if !two_level && i <= (~u64(0) - load.table) / u64(encoding.size) && load.table + i * u64(encoding.size) >= table_end {
			break
		}
		entry := if two_level {
			read_table_entry(img, first.table, first.size, i) or {
				if bound.guarded { return unresolved }
				break
			}
		} else {
			i
		}
		if entry > last_entry { last_entry = entry }
		raw := if encoding.size == 8 {
			read_table_pointer(img, load.table, entry) or {
				if bound.guarded { return unresolved }
				break
			}
		} else {
			read_table_entry(img, load.table, encoding.size, entry) or {
				if bound.guarded { return unresolved }
				break
			}
		}
		address := encoding.decode(raw)
		if !plausible_target(img, ctx, f, address, !bound.guarded && unproven, candidate) {
			if bound.guarded { return unresolved }
			break
		}
		targets << address
		if address != f.address && address in ctx.entries && address !in ctx.strong && address !in blocked {
			blocked << address
		}
	}
	// Exhausting a heuristic scan budget does not prove a selector bound.
	truncated := scan_capped || u64(targets.len) != bound.max + 1
	if (truncated && (!unproven || targets.len < 3)) || targets.len == 0 { return unresolved }
	if blocked.len > 0 {
		unresolved.blocked = blocked
		return unresolved
	}
	mut extents := []CodeRange{}
	count := if two_level { last_entry + 1 } else { u64(targets.len) }
	if count > (~u64(0) - load.table) / u64(encoding.size) { return unresolved }
	extents << CodeRange{ start: load.table, end: load.table + count * u64(encoding.size) }
	if two_level {
		extents << CodeRange{ start: first.table, end: first.table + u64(targets.len * first.size) }
	}
	mut needs := u32(0)
	if truncated {
		mut guarded_needs := u32(0)
		for fact in m.facts { if fact.bound.guarded { guarded_needs |= m.needs(fact.value, 0) } }
		selector_needs := m.needs(selector, 0)
		if selector_needs & guarded_needs != 0 { needs = selector_needs }
	}
	return JumpProof{
		kind:  .table
		table: JumpTable{
			jump:         jump
			load:         if two_level {
				first.address
			} else {
				load.address
			}
			address:      load.table
			encoding:     encoding
			targets:      targets
			bound_proven: !truncated
			extents:      extents
			needs:        needs
		}
	}
}
