// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Stack-stage driver and decisions translated from fd-analysis/src/stack/mod.rs.
module analysis

import ir

fn decide_slots(f &ir.Function, cfg &ir.Cfg, context &StackContext, live &SlotLiveness, mut scan FrameScan) {
	mut floor_known := scan.escapes.len > 0
	mut floor := i64(9223372036854775807)
	for escape in scan.escapes {
		if !escape.floor_known { floor_known = false }
		if escape.floor < floor { floor = escape.floor }
	}
	for index in 0 .. scan.slots.len {
		slot := scan.slots[index]
		mut reason := MemoryReason.none_
		mut saved := -1
		mut asserted_argument := false
		for site in scan.sites {
			if !site.stack_asserted { continue }
			if !site.sp_bounded {
				asserted_argument = true
				break
			}
			return_bytes := if site.kind == .tail_call {
				i64(0)
			} else {
				ir.return_address_size(site.abi)
			}
			lo := site.sp_lo + site.stack_min - return_bytes
			hi := site.sp_hi + site.stack_end - return_bytes
			if slot.lo < hi && slot.hi > lo {
				asserted_argument = true
				break
			}
		}
		if slot.base != 0 {
			reason = .aligned
		} else if asserted_argument {
			// Explicit outgoing bytes remain observable even if they resemble
			// private saves or fall in a different convention's shadow area.
			reason = .escaped
		} else if slot.lo < ir.return_address_size(f.abi) && slot.hi > 0 {
			reason = .return_address
		} else {
			mut shape := slot.hi - slot.lo > 64
			for pos in slot.first .. slot.first + slot.len {
				access := scan.accesses[scan.order[pos]]
				if access.store && (access.lo != slot.lo || access.hi != slot.hi) { shape = true }
			}
			if shape {
				reason = .shape
			} else if slot.hi - slot.lo > 8 {
				reason = .unsupported_width
			} else if cfg.predecessors[f.entry].len > 0 {
				reason = .entry_loop
			} else if live.below_sp[index] {
				reason = .below_call
			} else {
				saved = saved_shape(f, &scan, index)
				if saved >= 0 {
					for escape in scan.escapes {
						if escape.designates && !escape.handed_on && escape.bounded && escape.lo < slot.hi && escape.hi >= slot.lo {
							saved = -1
							break
						}
					}
				}
				if saved < 0 {
					if live.below_shadow[index] {
						reason = .below_call
					} else if scan.escapes.len > 0 && !(context.escape_rule == .floor && floor_known && slot.hi <= floor) {
						reason = .escaped
					}
				}
			}
		}
		scan.slots[index].kind = if reason != .none_ {
			.memory
		} else if saved >= 0 {
			.saved
		} else {
			.promoted
		}
		scan.slots[index].reason = reason
		scan.slots[index].saved_register = saved
	}
}

fn describe_frame(f &ir.Function, cfg &ir.Cfg, context &StackContext, scan &FrameScan, live &SlotLiveness, mut frame FrameInfo) {
	mut lowest := i64(0)
	for index, slot in scan.slots {
		mut offset := slot.lo
		mut size := int(slot.hi - slot.lo)
		mut base := slot.base
		if base != 0 {
			first := scan.accesses[scan.order[slot.first]]
			base = first.base
			offset = first.offset
			mut end := first.offset + first.size
			for pos in slot.first .. slot.first + slot.len {
				access := scan.accesses[scan.order[pos]]
				if access.offset < offset { offset = access.offset }
				if access.offset + access.size > end { end = access.offset + access.size }
			}
			size = int(end - offset)
		}
		kind := if context.promote { slot.kind } else { SlotKind.memory }
		frame.slots << FrameSlot{ base: base, offset: offset, size: size, kind: kind, reason: slot.reason, saved_register: slot.saved_register, area: frame_area(offset, f.abi), loads: slot.loads, stores: slot.stores }
		if kind == .promoted {
			frame.stats.slots_promoted++
		} else if kind == .saved {
			frame.stats.slots_saved++
		} else {
			frame.stats.slots_memory++
		}
		if kind in [.promoted, .saved] {
			frame.stats.accesses_promoted += slot.loads + slot.stores
		} else {
			frame.stats.accesses_memory += slot.loads + slot.stores
		}
		if slot.base == 0 && slot.lo < lowest { lowest = slot.lo }
		if slot.base == 0 && slot.lo >= ir.return_address_size(f.abi) && kind == .memory && live.at_entry(f.entry, index) {
			frame.inputs << StackInput{ offset: slot.lo, size: int(slot.hi - slot.lo), area: frame_area(slot.lo, f.abi) }
		}
	}
	if frame.canary.found {
		frame.slots << FrameSlot{ offset: frame.canary.offset, size: 8, kind: .canary, area: frame_area(frame.canary.offset, f.abi) }
		if frame.canary.offset < lowest { lowest = frame.canary.offset }
	}
	for arg in frame.stack_args {
		for index in 0 .. frame.slots.len {
			if frame.slots[index].base == 0 && arg.offset >= frame.slots[index].offset && arg.offset < frame.slots[index].offset + frame.slots[index].size {
				frame.slots[index].outgoing = true
				break
			}
		}
	}
	for site in scan.sites {
		if site.sp_bounded && site.sp_hi < lowest { lowest = site.sp_hi }
		if site.kind != .indirect_jump && site.sp.kind != .frame { frame.dynamic = true }
	}
	frame.dynamic = frame.dynamic || scan.unclassified > 0
	frame.frame_size = u64(-lowest)
	frame.escaped = scan.escapes.len > 0
	frame.escape_floor_known = frame.escaped
	frame.escape_floor = i64(9223372036854775807)
	for escape in scan.escapes {
		if !escape.floor_known { frame.escape_floor_known = false }
		if escape.floor < frame.escape_floor { frame.escape_floor = escape.floor }
	}
	frame.unclassified_accesses = scan.unclassified
	frame.stats.accesses_unclassified = scan.unclassified
	frame.stats.escapes = scan.escapes.len
	frame.inputs.sort(a.offset < b.offset)
	promoted := frame.stats.slots_promoted + frame.stats.slots_saved > 0
	frame.premises.call_frame = promoted && frame.calls.len > 0
	frame.premises.compiler_slots = frame.stats.slots_saved > 0 && (frame.escaped || frame.calls.len > 0)
	frame.premises.escape_floor = context.escape_rule == .floor && frame.escaped && frame.stats.slots_promoted > 0
	frame.accesses = scan.accesses.clone()
}

// analyze_stack converts register state to SSA, classifies the entire reachable
// frame, promotes eligible slots across branches and loops, and records exit and
// call-site facts. Private stores are removed only under the recorded premises.
pub fn analyze_stack(mut f ir.Function, context &StackContext) !FrameInfo {
	ir.build_ssa(mut f)!
	mut cfg := ir.control_flow(&f)
	mut frame := FrameInfo{}
	mut values := classify_frame(&f, &cfg, mut frame.aligned_bases)
	mut scan := scan_frame(&f, &cfg, &values, &frame.aligned_bases)
	frame.canary = remove_frame_canary(mut f, context, &values, &scan)
	if frame.canary.found {
		frame.premises.protector = true
		frame.stats.canaries = 1
		frame.stats.changed = true
		cfg = ir.control_flow(&f)
		frame.aligned_bases.clear()
		values = classify_frame(&f, &cfg, mut frame.aligned_bases)
		scan = scan_frame(&f, &cfg, &values, &frame.aligned_bases)
	}
	mut live := slot_liveness(&f, &cfg, &scan, context)
	frame.stats.cut_off = live.cut_off
	decide_slots(&f, &cfg, context, &live, mut scan)
	mut sp_lost := false
	for escape in scan.escapes { if !escape.bounded { sp_lost = true } }
	for site in scan.sites {
		if site.kind != .indirect_jump && site.sp.kind != .frame { sp_lost = true }
	}
	if !live.cut_off { live.solve(&f, &cfg, &scan, true) }
	if context.promote { promote_frame(mut f, &cfg, &scan, &live, sp_lost, mut frame) }
	frame.aligned_bases.clear()
	values = classify_frame(&f, &cfg, mut frame.aligned_bases)
	describe_exits(&f, &cfg, &scan, &values, mut frame)
	describe_call_frames(&f, &cfg, &scan, &live, mut frame)
	describe_frame(&f, &cfg, context, &scan, &live, mut frame)
	frame.addresses = values
	ir.verify(&f)!
	return frame
}

// refresh_frame re-reads value and call identities after SSA simplification.
// Slot decisions and their premises remain the ones proved before promotion.
pub fn refresh_frame(f &ir.Function, mut frame FrameInfo) ! {
	ir.verify(f)!
	cfg := ir.control_flow(f)
	frame.aligned_bases.clear()
	values := classify_frame(f, &cfg, mut frame.aligned_bases)
	scan := scan_frame(f, &cfg, &values, &frame.aligned_bases)
	mut live := slot_liveness(f, &cfg, &scan, &StackContext{})
	// Promotion removes the loads that proved the original argument-area upper
	// bound. Reuse that proof; widening it afterward would expose private spills.
	for index, site in scan.sites {
		if site.kind != .call { continue }
		for previous in frame.calls {
			if previous.inst == site.inst {
				live.area_end[index] = previous.area_end
				break
			}
		}
	}
	frame.exits.clear()
	frame.calls.clear()
	frame.tail_calls.clear()
	frame.stack_args.clear()
	describe_exits(f, &cfg, &scan, &values, mut frame)
	describe_call_frames(f, &cfg, &scan, &live, mut frame)
	for index in 0 .. frame.inputs.len {
		value := resolved(f, frame.inputs[index].load)
		frame.inputs[index] = StackInput{
			...frame.inputs[index]
			load: if value >= 0 && f.insts[value].op != .nop {
				value
			} else {
				-1
			}
		}
	}
	frame.addresses = values
}
