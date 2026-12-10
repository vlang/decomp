// SPDX-License-Identifier: MIT
// fd-discover/ctx.rs: immutable evidence during an exploration phase.
module discover

import image

struct DiscoveryContext {
mut:
	entries               map[u64]bool
	strong                map[u64]bool
	noreturn              map[u64]bool
	entry_depth           map[u64]i32
	anchors               map[u64]i32
	parts                 map[u64]u64
	chain_roots           map[u64]u64
	data                  []CodeRange
	hints                 []CodeRange
	handlers              []CodeRange
	stubs                 []CodeRange
	code                  []CodeRange
	frozen                CodeBits
	leaf_unwinding        bool
	unwind_unreliable     bool
	forced_code           []CodeRange
	function_ranges       []CodeRange
	function_bounds       map[u64]u64
	returning             map[u64]bool
	return_overrides      map[u64]ReturnOverride
	call_returns          map[u64]CallReturnOverride
	target_overrides      map[u64]TargetOverride
	override_destinations map[u64][]u64
}

fn new_context(img &image.Image, options &Options) DiscoveryContext {
	mut ctx := DiscoveryContext{ noreturn: options.noreturn_addresses.clone(), data: options.data_ranges.clone(), code: executable_ranges(img) }
	for s in img.symbols {
		if s.size == 0 || s.size > ~u64(0) - s.address { continue }
		if s.kind == .object && img.is_executable(s.address) {
			ctx.data << CodeRange{ start: s.address, end: s.address + s.size }
		}
		if s.kind == .function {
			ctx.hints << CodeRange{ start: s.address, end: s.address + s.size }
		}
	}
	if img.arch == .aarch64 {
		mut mapping_marks := map[u64]bool{}
		for symbol in img.symbols {
			if symbol.name.len < 2 || symbol.name[0] != `$` || symbol.name[1] !in [
				`d`,
				`x`,
			] || (symbol.name.len > 2 && symbol.name[2] != `.`) {
				continue
			}
			mapping_marks[symbol.address] = symbol.name[1] == `d` || mapping_marks[symbol.address]
		}
		mut addresses := mapping_marks.keys()
		addresses.sort()
		for i, address in addresses {
			if !mapping_marks[address] { continue }
			mapping := img.mapping_at(address) or { continue }
			if !mapping.executable { continue }
			mut end := mapping.va + mapping.size
			if i + 1 < addresses.len && addresses[i + 1] < end { end = addresses[i + 1] }
			ctx.data << CodeRange{ start: address, end: end }
		}
	}
	for h in img.functions {
		if h.source == 'pdata' { ctx.leaf_unwinding = img.abi in [.win64, .windows_arm64] }
		if h.size > 0 && h.size <= ~u64(0) - h.address {
			range := CodeRange{ start: h.address, end: h.address + h.size }
			ctx.hints << range
			if h.handler || h.lsda { ctx.handlers << range }
		}
		if h.chain_parent != 0 && h.chain_parent != h.address {
			ctx.chain_roots[h.address] = h.chain_parent
		}
		if h.frame_at_start { ctx.entry_depth[h.address] = h.frame_depth }
		if h.chained { ctx.entry_depth[h.address] = unknown_depth }
		if h.frame_depth != unknown_depth && h.prologue_offset > 0 && u64(h.prologue_offset) <= ~u64(0) - h.address {
			ctx.anchors[h.address + u64(h.prologue_offset)] = h.frame_depth
		}
		if img.abi == .windows_arm64 && h.source == 'pdata' {
			for address, depth in img.arm64_unwind_epilogue_depths(h.address) {
				if img.is_executable(address) { ctx.anchors[address] = depth }
			}
		}
	}
	for s in img.sections {
		if s.name in ['.plt', '.plt.got', '.plt.sec', '.plt.bnd', '__stubs', '__stub_helper'] && s.size <= ~u64(0) - s.address {
			ctx.stubs << CodeRange{ start: s.address, end: s.address + s.size }
		}
	}
	for warning in img.warnings {
		if warning.contains('unwind') || warning.contains('EH frame') || warning.contains('exception table') {
			ctx.unwind_unreliable = true
		}
	}
	normalize_ranges(mut ctx.data)
	normalize_ranges(mut ctx.hints)
	normalize_ranges(mut ctx.handlers)
	normalize_ranges(mut ctx.stubs)
	return ctx
}

fn (ctx &DiscoveryContext) foreign_part(address u64, entry u64) bool {
	if address !in ctx.parts { return false }
	mut owner := address
	for _ in 0 .. 64 {
		if owner !in ctx.parts { return owner != entry }
		owner = ctx.parts[owner]
	}
	return true
}

fn (ctx &DiscoveryContext) entry_at(address u64) i32 {
	return if address in ctx.entry_depth { ctx.entry_depth[address] } else { 0 }
}

fn (ctx &DiscoveryContext) outside_depth(address u64) i32 {
	if ctx.leaf_unwinding {
		if _ := range_at(&ctx.hints, address) { return unknown_depth }
		return 0
	}
	return unknown_depth
}

fn import_index(img &image.Image, target u64, slot u64) int {
	return img.import_index(target, slot) or { -1 }
}

fn follows_fill(img &image.Image, address u64) bool {
	if img.arch == .aarch64 {
		if address < 4 || address & 3 != 0 { return false }
		word := img.read_u32(address - 4) or { return false }
		return word == 0 || word == 0xd503201f || word & 0xffe0001f == 0xd4200000
	}
	if address == 0 || address & 15 != 0 { return false }
	return (img.read_u8(address - 1) or { u8(0) }) == 0xcc
}
