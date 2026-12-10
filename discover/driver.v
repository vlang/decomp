// SPDX-License-Identifier: MIT
// fd-discover/driver.rs: staged discovery with evidence and boundary fixed points.
module discover

import image

struct Seed {
mut:
	address  u64
	name     string
	source   string
	evidence Evidence
	stage    int  = 1
	alive    bool = true
	explored bool
	dirty    bool = true
	shared   bool
}

struct DiscoveryDriver {
mut:
	ctx             DiscoveryContext
	seeds           []Seed
	functions       []Function
	by_entry        map[u64]int
	pointer_targets map[u64]bool
	code_refs       map[u64]bool
	junk            CodeBits
	dead            CodeBits
	noreturn_ends   map[u64]bool
	new_entries     []u64
	diagnostics     []string
	stage           int = 1
	stats           Stats
}

fn source_priority(source &string) int {
	return match *source {
		'analyst' { -1 }
		'entry' { 0 }
		'explicit' { 1 }
		'debug' { 2 }
		'export' { 3 }
		'symbol' { 4 }
		'pdata', 'eh_frame', 'function_starts', 'cfguard', 'ifunc', 'funclet', 'unwind' { 5 }
		'import' { 6 }
		'call' { 7 }
		'tail target (likely)' { 8 }
		'shared tail' { 9 }
		'pointer (likely)' { 10 }
		'code reference (likely)' { 11 }
		else { 12 }
	}
}

fn (mut d DiscoveryDriver) add(img &image.Image, address u64, name &string, source string, evidence Evidence) bool {
	if (address == 0 && !(img.entry_present && img.entry == 0)) || !d.ctx.is_code(img, address) || !d.ctx.permits_entry(address) || (img.arch == .aarch64 && address & 3 != 0) {
		return false
	}
	if evidence == .strong {
		d.ctx.strong[address] = true
		d.ctx.entry_depth.delete(address)
	}
	if address in d.ctx.parts { d.ctx.parts.delete(address) }
	if address in d.by_entry {
		id := d.by_entry[address]
		if source_priority(&source) < source_priority(&d.seeds[id].source) {
			d.seeds[id].source = source.clone()
		}
		if name.len > 0 && (d.seeds[id].name.len == 0 || source in ['symbol', 'export', 'debug']) {
			d.seeds[id].name = name.clone()
		}
		if int(evidence) > int(d.seeds[id].evidence) { d.seeds[id].evidence = evidence }
		if d.seeds[id].alive { return false }
		d.seeds[id].alive = true
		d.seeds[id].explored = false
		d.seeds[id].dirty = true
		d.seeds[id].stage = d.stage
	} else {
		d.by_entry[address] = d.seeds.len
		d.seeds << Seed{ address: address, name: name.clone(), source: source.clone(), evidence: evidence, stage: d.stage }
		d.functions << Function{}
	}
	d.ctx.entries[address] = true
	d.new_entries << address
	return true
}

fn cold_name(name &string) bool {
	index := name.last_index('.cold') or { return false }
	end := index + 5
	if end == name.len { return true }
	if (*name)[end] != `.` || end + 1 == name.len { return false }
	for i in end + 1 .. name.len { if (*name)[i] < `0` || (*name)[i] > `9` { return false } }
	return true
}

fn (mut d DiscoveryDriver) seed(img &image.Image, options &Options) {
	empty := ''
	for boundary in options.overrides.functions {
		d.add(img, boundary.address, &empty, 'analyst', .strong)
	}
	for e in img.entries { d.add(img, e.address, &empty, 'entry', .strong) }
	d.add(img, img.entry, &empty, 'entry', .strong)
	for entry in options.extra_entries { d.add(img, entry, &empty, 'explicit', .strong) }
	for e in img.exports { d.add(img, e.address, &e.name, 'export', .strong) }
	for imp in img.imports { d.add(img, imp.stub, &imp.name, 'import', .strong) }
	for address, slot in img.import_stubs {
		if index := img.import_index(0, slot) {
			d.add(img, address, &img.imports[index].name, 'import', .strong)
		}
	}
	if !options.use_hints { return }
	for entry in options.debug_entries { d.add(img, entry, &empty, 'debug', .strong) }
	mut cold := map[u64]bool{}
	for symbol in img.symbols {
		if symbol.kind != .function { continue }
		fragment := cold_name(&symbol.name)
		if fragment { cold[symbol.address] = true }
		d.add(img, symbol.address, &symbol.name, 'symbol', if fragment {
			Evidence.weak
		} else {
			Evidence.strong
		})
	}
	for h in img.functions {
		fragment := h.frame_at_start || h.chained || h.address in cold
		evidence := if h.source in ['pdata', 'eh_frame'] {
			if fragment { Evidence.weak } else { Evidence.hinted }
		} else {
			Evidence.strong
		}
		d.add(img, h.address, &h.name, h.source.clone(), evidence)
		if fragment && h.address !in d.ctx.strong {
			d.ctx.entry_depth[h.address] = if h.frame_at_start {
				h.frame_depth
			} else {
				unknown_depth
			}
		}
	}
	for address, _ in cold {
		if address !in d.ctx.strong { d.ctx.entry_depth[address] = unknown_depth }
	}
	for funclet in img.funclets { d.add(img, funclet.address, &empty, 'funclet', .strong) }
}

fn (mut d DiscoveryDriver) find_noreturn_thunks(img &image.Image) {
	for address, slot in img.import_stubs {
		if slot in d.ctx.noreturn && !d.ctx.declared_returning(address, slot) {
			d.ctx.noreturn[address] = true
		}
	}
	for imp in img.imports {
		if imp.slot in d.ctx.noreturn && imp.stub != 0 && !d.ctx.declared_returning(imp.stub, imp.slot) {
			d.ctx.noreturn[imp.stub] = true
		}
	}
	if img.arch == .aarch64 { return }
	for range in d.ctx.code {
		mut at := range.start
		for at < range.end && range.end - at >= 6 {
			if (img.read_u8(at) or { u8(0) }) == 0xff && (img.read_u8(at + 1) or { u8(0) }) == 0x25 {
				displacement := i64(i32(img.read_u32(at + 2) or { 0 }))
				slot := checked_address(at + 6, displacement) or { 0 }
				if slot in d.ctx.noreturn && !d.ctx.declared_returning(at, slot) {
					d.ctx.noreturn[at] = true
					if at >= range.start + 4 && !d.ctx.declared_returning(at - 4, slot) && (img.read_u32(at - 4) or { 0 }) == 0xfa1e0ff3 {
						d.ctx.noreturn[at - 4] = true
					}
				}
			}
			at++
		}
	}
}

fn (mut d DiscoveryDriver) find_pointer_targets(img &image.Image) {
	if img.pointers.len > 0 {
		for p in img.pointers {
			if d.ctx.is_code(img, p.target) { d.pointer_targets[p.target] = true }
		}
		return
	}
	for mapping in img.mappings {
		if mapping.executable || mapping.file_size < 8 { continue }
		mut offset := (u64(0) - mapping.va) & 7
		for offset <= mapping.file_size && mapping.file_size - offset >= 8 {
			if target := img.read_u64(mapping.va + offset) {
				if d.ctx.is_code(img, target) { d.pointer_targets[target] = true }
			}
			offset += 8
		}
	}
}

fn (mut d DiscoveryDriver) explore_dirty(img &image.Image, options &Options) bool {
	mut entries := []u64{}
	for seed in d.seeds { if seed.alive && seed.dirty { entries << seed.address } }
	if entries.len == 0 { return false }
	entries.sort()
	mut calls := map[u64]bool{}
	mut tails := map[u64]bool{}
	for entry in entries {
		id := d.by_entry[entry]
		name := d.seeds[id].name.clone()
		source := d.seeds[id].source.clone()
		mut f := recover_function(img, &d.ctx, entry, &name, &source, options, d.seeds[id].stage > 1, options.max_instructions)
		annotate_function_overrides(mut f, &options.overrides)
		f.evidence = d.seeds[id].evidence
		f.stage = d.seeds[id].stage
		d.stats.explorations++
		d.stats.instructions_decoded += u64(f.instructions.len)
		for call in f.calls {
			if call.tail { continue }
			if call.target != 0 { calls[call.target] = true }
			for target in call.targets { calls[target] = true }
		}
		for target in f.tail_targets { tails[target] = true }
		for reference in f.references {
			if reference.kind == 'address' && d.ctx.is_code(img, reference.target) {
				d.code_refs[reference.target] = true
			}
		}
		d.functions[id] = f
		d.seeds[id].explored = true
		d.seeds[id].dirty = false
	}
	empty := ''
	mut targets := calls.keys()
	targets.sort()
	for target in targets {
		if target in d.ctx.entries {
			d.add(img, target, &empty, 'call', .strong)
		} else if d.stage > 1 && d.ctx.frozen.get(target) {
			d.stats.interior_calls++
		} else if d.stage == 1 || !d.junk.get(target) {
			d.add(img, target, &empty, 'call', .strong)
		}
	}
	mut tail_list := tails.keys()
	tail_list.sort()
	for target in tail_list {
		if target !in d.ctx.parts && !d.junk.get(target) {
			d.add(img, target, &empty, 'tail target (likely)', .hinted)
		}
	}
	return true
}

fn first_entry_at_or_after(entries &[]u64, address u64) int {
	mut lo := 0
	mut hi := entries.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if (*entries)[mid] < address { lo = mid + 1 } else { hi = mid }
	}
	return lo
}

fn (mut d DiscoveryDriver) requeue_stale() bool {
	if d.new_entries.len == 0 { return false }
	mut entries := []u64{cap: d.new_entries.len}
	for entry in d.new_entries {
		if entry in d.ctx.entries { entries << entry }
	}
	entries.sort()
	d.new_entries.clear()
	mut changed := false
	for i in 0 .. d.seeds.len {
		if !d.seeds[i].alive || !d.seeds[i].explored { continue }
		for block_index in 0 .. d.functions[i].blocks.len {
			b := &d.functions[i].blocks[block_index]
			// Find the first active entry in the block, excluding the owner.
			mut lo := first_entry_at_or_after(&entries, b.address)
			for lo < entries.len && entries[lo] == d.seeds[i].address { lo++ }
			if lo < entries.len && entries[lo] < b.end_address {
				d.seeds[i].dirty = true
				changed = true
				break
			}
		}
	}
	return changed
}

fn (mut d DiscoveryDriver) settle(img &image.Image, options &Options) {
	mut iterations := 0
	for iterations < 256 {
		if d.explore_dirty(img, options) {
			iterations++
			continue
		}
		iterations++
		if d.requeue_stale() || d.drop_entries_in_tables() || d.merge_fragments(img) || d.split_shared(img) || d.infer_noreturn() {
			continue
		}
		return
	}
	d.diagnostics << 'function boundaries did not settle after 256 rounds'
}

pub fn discover(img &image.Image, options &Options) !Program {
	validate_overrides(img, &options.overrides)!
	mut driver := DiscoveryDriver{ ctx: new_context(img, options) }
	driver.ctx.apply_overrides(img, &options.overrides)!
	driver.diagnostics = override_diagnostics(&options.overrides)
	driver.find_noreturn_thunks(img)
	driver.find_pointer_targets(img)
	driver.seed(img, options)
	driver.settle(img, options)
	if options.pointer_scan {
		driver.stage = 2
		driver.pointer_stage(img, options)
	}
	if options.gap_scan {
		driver.stage = 3
		driver.gap_stage(img, options)
	}
	mut program := finish_program(img, mut driver)
	program.analysis_ranges = options.overrides.ranges.clone()
	validate_recovered_overrides(img, &program, &options.overrides)!
	return program
}
