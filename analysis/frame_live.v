// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translation of fd-analysis/src/stack/live.rs: separate load-only and site-aware
// liveness, with the same conservative memory cut-off and call argument bounds.
module analysis

import ir

struct SlotLiveness {
mut:
	words        int
	live_in      []u64
	gen          []u64
	kill         []u64
	area_end     []i64
	below_shadow []bool
	below_sp     []bool
	cut_off      bool
}

fn bit_has(bits &[]u64, start int, slot int) bool {
	index := start + slot / 64
	return index >= 0 && index < bits.len && (*bits)[index] & (u64(1) << (slot % 64)) != 0
}

fn bit_set(mut bits []u64, start int, slot int, enabled bool) {
	index := start + slot / 64
	if index < 0 || index >= bits.len { return }
	mask := u64(1) << (slot % 64)
	if enabled { bits[index] |= mask } else { bits[index] &= ~mask }
}

fn (live &SlotLiveness) at_entry(block int, slot int) bool {
	return live.cut_off || bit_has(&live.live_in, block * live.words, slot)
}

fn observed_slots(site FrameSite, area_end i64, shadow i64, return_size i64) (i64, i64, bool) {
	if site.kind == .ret { return 0, 0, false }
	if site.kind == .indirect_jump {
		return i64(-9223372036854775807) - 1, i64(9223372036854775807), true
	}
	if site.sp.kind == .frame {
		call_shadow := if site.has_abi { shadow_bytes(site.abi) } else { shadow }
		return_bytes := if site.has_abi { ir.return_address_size(site.abi) } else { return_size }
		if site.kind == .tail_call {
			mut lo := site.sp_lo + return_bytes + call_shadow
			if site.stack_asserted && site.sp_lo + site.stack_min < lo {
				lo = site.sp_lo + site.stack_min
			}
			return lo, i64(9223372036854775807), site.stack_asserted
		}
		mut lo := site.sp_lo + call_shadow
		mut hi := area_end
		if site.stack_asserted {
			if site.sp_lo + site.stack_min - return_bytes < lo {
				lo = site.sp_lo + site.stack_min - return_bytes
			}
			if site.sp_lo + site.stack_end - return_bytes > hi {
				hi = site.sp_lo + site.stack_end - return_bytes
			}
		}
		return lo, hi, site.stack_asserted
	}
	return i64(-9223372036854775807) - 1, i64(9223372036854775807), false
}

fn live_out(live &SlotLiveness, cfg &ir.Cfg, block int) []u64 {
	mut out := []u64{len: live.words}
	for successor in cfg.successors[block] {
		for word in 0 .. live.words { out[word] |= live.live_in[successor * live.words + word] }
	}
	return out
}

fn (mut live SlotLiveness) mark_site(scan &FrameScan, site_index int, shadow i64, return_size i64, mut row []u64, start int) {
	site := scan.sites[site_index]
	lo, hi, saved_too := observed_slots(site, live.area_end[site_index], shadow, return_size)
	if lo >= hi { return }
	for index, slot in scan.slots {
		if slot.hi <= lo { continue }
		if slot.lo >= hi { break }
		if saved_too || slot.kind != .saved { bit_set(mut row, start, index, true) }
	}
}

fn (mut live SlotLiveness) solve(f &ir.Function, cfg &ir.Cfg, scan &FrameScan, with_sites bool) {
	rows := live.words * f.blocks.len
	live.live_in = []u64{len: rows}
	live.gen = []u64{len: rows}
	live.kill = []u64{len: rows}
	shadow := shadow_bytes(f.abi)
	mut site_of := []int{len: f.insts.len, init: -1}
	mut term_site := []int{len: f.blocks.len, init: -1}
	for index, site in scan.sites {
		if site.inst >= 0 { site_of[site.inst] = index } else { term_site[site.block] = index }
	}
	for block in cfg.order {
		start := block * live.words
		if with_sites && term_site[block] >= 0 {
			mut row := live.gen[start..start + live.words].clone()
			live.mark_site(scan, term_site[block], shadow, ir.return_address_size(f.abi), mut row, 0)
			for word in 0 .. live.words { live.gen[start + word] = row[word] }
		}
		for pos := f.blocks[block].instructions.len - 1; pos >= 0; pos-- {
			id := f.blocks[block].instructions[pos]
			access_id := if id < scan.access_of.len { scan.access_of[id] } else { -1 }
			if access_id >= 0 {
				access := scan.accesses[access_id]
				bit_set(mut live.gen, start, access.slot, !access.store)
				if access.store { bit_set(mut live.kill, start, access.slot, true) }
			} else if with_sites && site_of[id] >= 0 {
				mut row := live.gen[start..start + live.words].clone()
				live.mark_site(scan, site_of[id], shadow, ir.return_address_size(f.abi), mut row, 0)
				for word in 0 .. live.words { live.gen[start + word] = row[word] }
			}
		}
	}
	mut changed := true
	for changed {
		changed = false
		for pos := cfg.order.len - 1; pos >= 0; pos-- {
			block := cfg.order[pos]
			out := live_out(&live, cfg, block)
			start := block * live.words
			for word in 0 .. live.words {
				value := live.gen[start + word] | (out[word] & ~live.kill[start + word])
				if value != live.live_in[start + word] {
					live.live_in[start + word] = value
					changed = true
				}
			}
		}
	}
}

fn slot_liveness(f &ir.Function, cfg &ir.Cfg, scan &FrameScan, context &StackContext) SlotLiveness {
	words := (scan.slots.len + 63) / 64
	mut live := SlotLiveness{
		words:        words
		area_end:     []i64{len: scan.sites.len}
		below_shadow: []bool{len: scan.slots.len}
		below_sp:     []bool{len: scan.slots.len}
		cut_off:      f.blocks.len > 0 && words > context.max_liveness_words / 3 / f.blocks.len
	}
	shadow := shadow_bytes(f.abi)
	if live.cut_off {
		for site in scan.sites {
			if site.kind != .call { continue }
			call_shadow := if site.has_abi { shadow_bytes(site.abi) } else { shadow }
			for index, slot in scan.slots {
				if site.sp_bounded && slot.lo < site.sp_hi { live.below_sp[index] = true }
				if !site.sp_bounded || slot.lo < site.sp_hi + call_shadow {
					live.below_shadow[index] = true
				}
			}
		}
		return live
	}
	live.solve(f, cfg, scan, false)
	mut site_of := []int{len: f.insts.len, init: -1}
	for index, site in scan.sites { if site.inst >= 0 { site_of[site.inst] = index } }
	for block in cfg.order {
		mut out := live_out(&live, cfg, block)
		for pos := f.blocks[block].instructions.len - 1; pos >= 0; pos-- {
			id := f.blocks[block].instructions[pos]
			access_id := scan.access_of[id]
			if access_id >= 0 {
				access := scan.accesses[access_id]
				bit_set(mut out, 0, access.slot, !access.store)
			} else if site_of[id] >= 0 {
				index := site_of[id]
				site := scan.sites[index]
				if site.kind != .call { continue }
				call_shadow := if site.has_abi { shadow_bytes(site.abi) } else { shadow }
				mut area_end := i64(0)
				mut found := false
				for slot_id, slot in scan.slots {
					if !bit_has(&out, 0, slot_id) { continue }
					if site.sp_bounded && slot.lo < site.sp_hi { live.below_sp[slot_id] = true }
					if !site.sp_bounded || slot.lo < site.sp_hi + call_shadow {
						live.below_shadow[slot_id] = true
					}
					if !found && site.sp.kind == .frame && site.sp_lo == site.sp_hi && slot.base == 0 && slot.lo >= site.sp_lo + call_shadow {
						area_end = if slot.lo < 0 { slot.lo } else { i64(0) }
						found = true
					}
				}
				live.area_end[index] = area_end
			}
		}
	}
	return live
}
