// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translation of fd-analysis/src/stack/exits.rs.
module analysis

import ir

fn holds_entry(f &ir.Function, cfg &ir.Cfg, value int, reg int) bool {
	mut pending := [value]
	mut seen := map[int]bool{}
	mut found := false
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 { return false }
		if id in seen { continue }
		if seen.len >= 64 { return false }
		seen[id] = true
		i := f.insts[id]
		if i.op == .entry_reg && i.reg == reg {
			found = true
		} else if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if input.pred >= 0 && cfg.rank[input.pred] >= 0 { pending << input.value }
			}
		} else {
			return false
		}
	}
	return found
}

fn saved_shape(f &ir.Function, scan &FrameScan, slot_id int) int {
	slot := scan.slots[slot_id]
	saved := callee_saved(f.abi)
	mut reg := -1
	for index in slot.first .. slot.first + slot.len {
		access := scan.accesses[scan.order[index]]
		if !access.store { continue }
		value := resolved(f, f.insts[access.inst].b)
		if value < 0 { return -1 }
		i := f.insts[value]
		if i.op != .entry_reg || !saved.contains(i.reg) || (reg >= 0 && reg != i.reg) { return -1 }
		reg = i.reg
	}
	if reg < 0 || ir.register_bits(reg) != (slot.hi - slot.lo) * 8 { return -1 }
	return reg
}

fn reloads_saved(f &ir.Function, cfg &ir.Cfg, scan &FrameScan, value int, reg int) bool {
	mut pending := [value]
	mut seen := map[int]bool{}
	mut reload := false
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 { return false }
		if id in seen { continue }
		if seen.len >= 64 { return false }
		seen[id] = true
		i := f.insts[id]
		if i.op == .entry_reg && i.reg == reg { continue }
		if i.op == .load && id < scan.access_of.len && scan.access_of[id] >= 0 {
			access := scan.accesses[scan.access_of[id]]
			if saved_shape(f, scan, access.slot) != reg { return false }
			reload = true
		} else if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if input.pred >= 0 && cfg.rank[input.pred] >= 0 { pending << input.value }
			}
		} else {
			return false
		}
	}
	return reload
}

fn describe_exits(f &ir.Function, cfg &ir.Cfg, scan &FrameScan, values &[]FrameValue, mut frame FrameInfo) {
	saved := callee_saved(f.abi)
	written := written_registers(f)
	mut preserved_everywhere := saved
	mut balanced := true
	mut indirect := false
	for site in scan.sites {
		if site.kind == .call { continue }
		if site.kind == .indirect_jump {
			indirect = true
			continue
		}
		state := &f.blocks[site.block].register_out
		sp := frame_class(values, snapshot_value(state, ir.stack_register(f.abi)))
		expected := if site.kind == .tail_call { i64(0) } else { ir.return_address_size(f.abi) }
		balance := if sp.kind == .frame && sp.base == 0 {
			if sp.offset == expected { StackBalance.balanced } else { StackBalance.offset }
		} else {
			StackBalance.unknown
		}
		mut preserved := RegisterSet{}
		mut restored := RegisterSet{}
		mut clobbered := RegisterSet{}
		for reg in 0 .. ir.register_count {
			value := snapshot_value(state, reg)
			if saved.contains(reg) && ((!written.contains(reg) && value < 0) || holds_entry(f, cfg, value, reg)) {
				preserved.insert(reg)
			} else if saved.contains(reg) && reloads_saved(f, cfg, scan, value, reg) {
				restored.insert(reg)
			} else {
				id := resolved(f, value)
				if id >= 0 && f.insts[id].op == .undef && f.insts[id].undef_kind == .clobber && f.insts[id].reg == reg {
					clobbered.insert(reg)
				}
			}
		}
		preserved_everywhere = preserved_everywhere.intersection(preserved)
		if balance != .balanced {
			balanced = false
			frame.diagnostics << 'stack pointer at 0x${f.blocks[site.block].term.address:x} is not proven balanced'
		}
		frame.premises.reloaded_saves = frame.premises.reloaded_saves || !restored.empty()
		frame.exits << ExitFrame{ block: site.block, tail_call: site.kind == .tail_call, balance: balance, offset: sp.offset - expected, preserved: preserved, clobbered: clobbered, restored: restored }
	}
	frame.preserved = if frame.exits.len == 0 || indirect {
		RegisterSet{}
	} else {
		preserved_everywhere
	}
	frame.balanced = balanced && frame.exits.len > 0
}

enum ReachKind {
	nothing
	store
	entry
	kill
	partial
	merge
	limit
}

struct ReachingStore {
	kind ReachKind
	inst int = -1
}

struct StoreWalk {
	block  int
	before int = -1
}

fn meet_store(a ReachingStore, b ReachingStore) ReachingStore {
	if a.kind == .nothing { return b }
	if a.kind == .store && b.kind == .store {
		return if a.inst == b.inst { a } else { ReachingStore{ kind: .merge } }
	}
	if a.kind == .store { return b }
	return a
}

fn relative_address(f &ir.Function, address int, base int) ?i64 {
	id := resolved(f, address)
	root := resolved(f, base)
	if id < 0 || root < 0 { return none }
	if id == root { return i64(0) }
	i := f.insts[id]
	if i.op == .add && resolved(f, i.a) == root {
		if c := constant(f, i.b) { return i64(c) }
	}
	if i.op == .add && resolved(f, i.b) == root {
		if c := constant(f, i.a) { return i64(c) }
	}
	return none
}

fn reaching_stack_store(f &ir.Function, cfg &ir.Cfg, scan &FrameScan, site FrameSite, position i64, size int, relative int) ReachingStore {
	mut work := [StoreWalk{site.block, site.inst}]
	mut seen := []bool{len: f.blocks.len}
	mut result := ReachingStore{}
	mut walked := 0
	for work.len > 0 {
		walk := work.pop()
		walked++
		if walked > 64 { return ReachingStore{ kind: .limit } }
		mut end := f.blocks[walk.block].instructions.len
		if walk.before >= 0 {
			for pos, id in f.blocks[walk.block].instructions {
				if id == walk.before {
					end = pos
					break
				}
			}
		}
		mut found := ReachingStore{}
		for pos := end - 1; pos >= 0; pos-- {
			id := f.blocks[walk.block].instructions[pos]
			i := f.insts[id]
			if i.op in [.call, .unknown] {
				found = ReachingStore{ kind: .kill }
				break
			}
			if i.op != .store { continue }
			mut lo := i64(0)
			mut hi := i64(0)
			mut exact := false
			if relative >= 0 {
				if offset := relative_address(f, i.a, relative) {
					lo = offset
					hi = offset + i.bits / 8
					exact = true
				} else {
					continue
				}
			} else if id < scan.access_of.len && scan.access_of[id] >= 0 {
				access := scan.accesses[scan.access_of[id]]
				lo = access.lo
				hi = access.hi
				exact = access.base == 0
			} else {
				continue
			}
			if hi <= position || lo >= position + size { continue }
			width_matches := if site.stack_asserted {
				hi - lo >= size
			} else if f.abi.is_arm64() {
				hi - lo == size
			} else {
				hi - lo <= size
			}
			found = if exact && lo == position && width_matches {
				ReachingStore{ kind: .store, inst: id }
			} else {
				ReachingStore{ kind: .partial }
			}
			break
		}
		if found.kind != .nothing {
			result = meet_store(result, found)
			if result.kind != .store { return result }
			continue
		}
		if walk.block == f.entry || cfg.predecessors[walk.block].len == 0 {
			return ReachingStore{ kind: .entry }
		}
		for pred in cfg.predecessors[walk.block] {
			if cfg.rank[pred] >= 0 && !seen[pred] {
				seen[pred] = true
				work << StoreWalk{ block: pred }
			}
		}
	}
	return result
}

struct StackStoreCandidate {
	offset i64
	size   int
}

// Darwin packs narrow stack arguments, and AAPCS64 homogeneous aggregates can
// have adjacent four-byte members. Probe the bytes actually written rather than
// treating each argument as an eight-byte slot: a neighboring STRB must not
// invalidate an otherwise complete argument. The reaching-store walk still
// rejects partial overwrites of any candidate's own byte range.
fn arm_stack_store_candidates(f &ir.Function, cfg &ir.Cfg, scan &FrameScan, relative int) []StackStoreCandidate {
	mut candidates := []StackStoreCandidate{}
	if relative < 0 {
		for access in scan.accesses {
			if access.store && access.base == 0 && access.size > 0 && access.size <= 8 && f.insts[access.inst].op == .store {
				candidates << StackStoreCandidate{access.lo, access.size}
			}
		}
	} else {
		for block in cfg.order {
			for id in f.blocks[block].instructions {
				i := f.insts[id]
				if i.op != .store || i.bits < 8 || i.bits > 64 { continue }
				if offset := relative_address(f, i.a, relative) {
					candidates << StackStoreCandidate{offset, i.bits / 8}
				}
			}
		}
	}
	candidates.sort_with_compare(fn (a &StackStoreCandidate, b &StackStoreCandidate) int {
		if a.offset != b.offset { return if a.offset < b.offset { -1 } else { 1 } }
		return a.size - b.size
	})
	mut unique := []StackStoreCandidate{cap: candidates.len}
	for candidate in candidates {
		if unique.len == 0 || candidate != unique.last() { unique << candidate }
	}
	return unique
}

fn only_stack_argument(scan &FrameScan, offset i64) bool {
	id := scan.slot_at(offset)
	if id < 0 || scan.slots[id].loads != 0 { return false }
	slot := scan.slots[id]
	for escape in scan.escapes {
		if escape.designates && escape.bounded && escape.lo < slot.hi && escape.hi >= slot.lo {
			return false
		}
	}
	return true
}

fn describe_call_frames(f &ir.Function, cfg &ir.Cfg, scan &FrameScan, live &SlotLiveness, mut frame FrameInfo) {
	mut stored := map[i64]bool{}
	for access in scan.accesses {
		if access.store && access.base == 0 && access.size <= 8 && f.insts[access.inst].op == .store {
			stored[access.lo] = true
		}
	}
	for site_index, site in scan.sites {
		abi := if site.has_abi { site.abi } else { f.abi }
		shadow := shadow_bytes(abi)
		tail := site.kind == .tail_call && site.sp.kind == .frame && site.sp.base == 0 && site.sp.offset == 0
		if site.kind != .call && !tail { continue }
		sp_known := tail || (site.sp.kind == .frame && site.sp_lo == site.sp_hi)
		sp := if tail { ir.return_address_size(abi) } else { site.sp_lo }
		mut area_end := if tail {
			ir.return_address_size(abi) + shadow + 8 * 32
		} else {
			live.area_end[site_index]
		}
		mut relative := -1
		if !sp_known && site.inst >= 0 {
			relative = snapshot_value(&f.calls[int(f.insts[site.inst].imm)].state, ir.stack_register(f.abi))
		}
		start := if sp_known { sp + shadow } else { shadow }
		first := frame.stack_args.len
		mut written := u32(0)
		if (sp_known || relative >= 0) && site.stack_asserted && site.call >= 0 {
			for param in f.calls[site.call].stack_params {
				offset := (if sp_known { sp } else { i64(0) }) + param.offset - ir.return_address_size(abi)
				size := param.bits / 8
				if sp_known && offset + size > area_end { area_end = offset + size }
				word := (param.offset - ir.stack_argument_offset(abi)) / 8
				if sp_known && word >= 0 && word < 32 { written |= u32(1) << int(word) }
				reach := reaching_stack_store(f, cfg, scan, site, offset, size, relative)
				if reach.kind != .store { continue }
				store := f.insts[reach.inst]
				frame.stack_args << StackArgument{ offset: offset, size: size, value: store.b, store: reach.inst, only_argument: relative < 0 && only_stack_argument(scan, offset) }
			}
		} else if (sp_known || relative >= 0) && abi.is_arm64() {
			for candidate in arm_stack_store_candidates(f, cfg, scan, relative) {
				delta := candidate.offset - start
				if candidate.offset < start || delta < 0 || delta >= 128 { continue }
				if sp_known && (candidate.offset >= area_end || candidate.size > area_end - candidate.offset) {
					continue
				}
				if sp_known { written |= u32(1) << int(delta / 8) }
				if frame.stack_args.len - first >= 32 { continue }
				reach := reaching_stack_store(f, cfg, scan, site, candidate.offset, candidate.size, relative)
				if reach.kind != .store { continue }
				store := f.insts[reach.inst]
				frame.stack_args << StackArgument{ offset: candidate.offset, size: candidate.size, value: store.b, store: reach.inst, only_argument: relative < 0 && only_stack_argument(scan, candidate.offset) }
			}
		} else if sp_known || relative >= 0 {
			for position in 0 .. 16 {
				offset := start + i64(position) * 8
				if sp_known && offset >= area_end { break }
				if sp_known && offset !in stored { continue }
				if sp_known { written |= u32(1) << position }
				reach := reaching_stack_store(f, cfg, scan, site, offset, 8, relative)
				if reach.kind != .store { continue }
				store := f.insts[reach.inst]
				frame.stack_args << StackArgument{ offset: offset, size: store.bits / 8, value: store.b, store: reach.inst, only_argument: relative < 0 && only_stack_argument(scan, offset) }
			}
		}
		call := CallFrame{ inst: site.inst, block: site.block, sp_known: sp_known, sp: sp, relative: relative >= 0, written: written, args_start: first, args_len: frame.stack_args.len - first, area_end: area_end }
		if tail { frame.tail_calls << call } else { frame.calls << call }
	}
}
