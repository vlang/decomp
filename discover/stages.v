// SPDX-License-Identifier: MIT
// fd-discover/driver.rs: frozen higher-confidence bytes, pointer/gap probes.
module discover

import image

fn (mut d DiscoveryDriver) freeze() {
	d.ctx.frozen = CodeBits{}
	d.noreturn_ends.clear()
	for i, seed in d.seeds {
		if !seed.alive || !seed.explored { continue }
		for b in d.functions[i].blocks {
			d.ctx.frozen.set_range(b.address, b.end_address)
			if b.end == .noreturn { d.noreturn_ends[b.end_address] = true }
		}
		for table in d.functions[i].tables {
			for extent in table.extents { d.ctx.data << extent }
		}
	}
	normalize_ranges(mut d.ctx.data)
	d.ctx.data = remove_code_ranges(&d.ctx.data, &d.ctx.forced_code)
}

fn (d &DiscoveryDriver) open_candidate(img &image.Image, address u64) bool {
	if (img.arch == .aarch64 && address & 3 != 0) || !d.ctx.is_code(img, address) || !d.ctx.permits_entry(address) || address in d.ctx.entries || d.ctx.frozen.get(address) || d.junk.get(address) {
		return false
	}
	if _ := range_at(&d.ctx.data, address) { return false }
	if _ := range_at(&d.ctx.hints, address) { return false }
	return true
}

fn (d &DiscoveryDriver) plausible_start(img &image.Image, address u64) bool {
	if img.arch == .aarch64 { return address & 3 == 0 }
	if img.pointers.len > 0 || address & 15 == 0 || address == 0 || !d.ctx.is_code(img, address - 1) {
		return true
	}
	byte := img.read_u8(address - 1) or { return true }
	return d.ctx.frozen.get(address - 1) || byte in [u8(0xcc), 0x90, 0xc3, 0]
}

fn (mut d DiscoveryDriver) pointer_stage(img &image.Image, options &Options) {
	empty := ''
	for _ in 0 .. 8 {
		d.freeze()
		mut candidates := d.pointer_targets.clone()
		for address, _ in d.code_refs { candidates[address] = true }
		mut ordered := candidates.keys()
		ordered.sort()
		mut accepted := []u64{}
		for address in ordered {
			if !d.open_candidate(img, address) || !d.plausible_start(img, address) { continue }
			span := img.file_span(address) or { continue }
			padding := padding_len(img, address, address + u64(span.size))
			if padding > 0 && !(hotpatch_nop(img, address) && follows_fill(img, address) && !d.ctx.frozen.get(address - 1)) {
				continue
			}
			probe := recover_function(img, &d.ctx, address, &empty, &empty, options, true, 2048)
			d.stats.explorations++
			d.stats.instructions_decoded += u64(probe.instructions.len)
			if probe.is_clean() {
				accepted << address
			} else {
				d.junk.set(address)
				d.stats.rejected_candidates++
			}
		}
		if accepted.len == 0 { break }
		for address in accepted {
			source := if address in d.pointer_targets {
				'pointer (likely)'
			} else {
				'code reference (likely)'
			}
			d.add(img, address, &empty, source.clone(), .weak)
			d.ctx.entry_depth[address] = d.ctx.outside_depth(address)
		}
		d.settle(img, options)
	}
}

fn (d &DiscoveryDriver) gaps() []CodeRange {
	mut out := []CodeRange{}
	for code in d.ctx.code {
		mut from := code.start
		for from < code.end {
			start := d.ctx.frozen.next(from, code.end, false) or { break }
			end := d.ctx.frozen.next(start, code.end, true) or { code.end }
			mut at := start
			for stub in d.ctx.stubs {
				if stub.end <= at || stub.start >= end { continue }
				if stub.start > at { out << CodeRange{ start: at, end: stub.start } }
				if stub.end > at { at = stub.end }
			}
			if at < end { out << CodeRange{ start: at, end: end } }
			from = end
		}
	}
	return out
}

fn (mut d DiscoveryDriver) gap_stage(img &image.Image, options &Options) {
	empty := ''
	for _ in 0 .. 8 {
		d.freeze()
		gaps := d.gaps()
		mut accepted := []u64{}
		for gap in gaps {
			step := if img.arch == .aarch64 { u64(4) } else { u64(1) }
			mut at := gap.start
			for at < gap.end {
				if img.arch == .aarch64 && at & 3 != 0 {
					at += 4 - (at & 3)
					continue
				}
				if d.ctx.frozen.get(at) {
					at = d.ctx.frozen.next(at, gap.end, false) or { gap.end }
					continue
				}
				if range := range_at(&d.ctx.data, at) {
					at = range.end
					continue
				}
				if range := range_at(&d.ctx.hints, at) {
					at = range.end
					continue
				}
				if d.junk.get(at) || d.dead.get(at) {
					at += step
					continue
				}
				if !d.ctx.permits_entry(at) {
					at += step
					continue
				}
				padding := padding_len(img, at, gap.end)
				if padding > 0 && !(at > gap.start && hotpatch_nop(img, at) && follows_fill(img, at)) {
					at += u64(padding)
					continue
				}
				probe := recover_function(img, &d.ctx, at, &empty, &empty, options, true, options.max_instructions)
				d.stats.explorations++
				d.stats.instructions_decoded += u64(probe.instructions.len)
				if probe.is_clean() {
					dead := at in d.noreturn_ends
					for block in probe.blocks {
						d.ctx.frozen.set_range(block.address, block.end_address)
						if dead { d.dead.set_range(block.address, block.end_address) }
					}
					if !dead { accepted << at }
				} else {
					mut skip := at + step
					if probe.blocks.len > 0 && probe.blocks[0].address == at && probe.blocks[0].end_address > skip {
						skip = probe.blocks[0].end_address
					}
					if skip > gap.end { skip = gap.end }
					d.junk.set_range(at, skip)
					d.stats.rejected_candidates++
					at = skip
				}
			}
		}
		if accepted.len == 0 { break }
		// Overlay claims only bounded the scan. New accepted functions must be
		// explored against the preceding round's ownership, not their own bytes.
		d.freeze()
		for address in accepted {
			d.add(img, address, &empty, 'gap scan (likely)', .weak)
			d.ctx.entry_depth[address] = d.ctx.outside_depth(address)
		}
		d.settle(img, options)
	}
}
