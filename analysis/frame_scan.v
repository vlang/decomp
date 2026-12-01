// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translation of fd-analysis/src/stack/slots.rs.
module analysis

import ir

struct FrameEscape {
	inst        int
	bounded     bool
	lo          i64
	hi          i64
	floor_known bool
	floor       i64
	designates  bool
	handed_on   bool
}

enum FrameSiteKind {
	call
	tail_call
	ret
	indirect_jump
}

struct FrameSite {
	call           int = -1
	abi            ir.Abi
	has_abi        bool
	stack_asserted bool
	stack_min      i64
	stack_end      i64
	inst           int = -1
	block          int
	kind           FrameSiteKind
	sp             FrameValue
	sp_bounded     bool
	sp_lo          i64
	sp_hi          i64
}

struct SlotData {
mut:
	lo             i64
	hi             i64
	start_hi       i64
	base           int
	first          int
	len            int
	loads          int
	stores         int
	kind           SlotKind = .promoted
	reason         MemoryReason
	saved_register int = -1
}

struct FrameScan {
mut:
	accesses     []StackAccess
	access_of    []int
	escapes      []FrameEscape
	sites        []FrameSite
	unclassified int
	order        []int
	slots        []SlotData
}

fn (mut scan FrameScan) escape(f &ir.Function, values &[]FrameValue, aligned &[]AlignedBase, inst int, value int, unbounded bool, handed_on bool) {
	class := frame_class(values, value)
	if class.kind !in [.frame, .indexed] { return }
	lo, hi := frame_range(class, aligned)
	op := if inst >= 0 { f.insts[inst].op } else { ir.Op.nop }
	result := frame_class(values, inst)
	scan.escapes << FrameEscape{
		inst:        inst
		bounded:     true
		lo:          lo
		hi:          hi
		floor_known: !unbounded && (class.kind == .frame || class.nonnegative)
		floor:       lo
		designates:  result.kind != .below && op !in [.eq, .ne, .ult, .ule, .ugt, .uge, .slt, .sle,
			.sgt, .sge]
		handed_on:   handed_on
	}
}

fn snapshot_value(values &[]int, reg int) int {
	return if reg >= 0 && reg < values.len { (*values)[reg] } else { -1 }
}

fn make_frame_site(inst int, block int, kind FrameSiteKind, value FrameValue, aligned &[]AlignedBase) FrameSite {
	lo, hi := frame_range(value, aligned)
	return FrameSite{
		inst:       inst
		block:      block
		kind:       kind
		sp:         value
		sp_bounded: value.kind in [
			.frame,
			.below,
		]
		sp_lo:      lo
		sp_hi:      hi
	}
}

fn call_frame_site(f &ir.Function, site FrameSite, index int) FrameSite {
	if index < 0 || index >= f.calls.len { return site }
	call := &f.calls[index]
	mut lo := i64(1048576)
	mut hi := i64(0)
	for param in call.stack_params {
		if param.offset < lo { lo = param.offset }
		if param.offset + param.bits / 8 > hi { hi = param.offset + param.bits / 8 }
	}
	return FrameSite{ ...site, call: index, abi: call.effective_abi(f.abi), has_abi: true, stack_asserted: call.stack_params.len > 0, stack_min: lo, stack_end: hi }
}

fn scan_frame(f &ir.Function, cfg &ir.Cfg, values &[]FrameValue, aligned &[]AlignedBase) FrameScan {
	mut scan := FrameScan{ access_of: []int{len: f.insts.len, init: -1} }
	saved := callee_saved(f.abi)
	for block in cfg.order {
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if i.op in [.nop, .set_reg, .entry_reg, .get_reg] { continue }
			if i.op in [.load, .store] {
				class := frame_class(values, i.a)
				if class.kind == .frame {
					lo, hi := frame_range(class, aligned)
					size := i.bits / 8
					scan.access_of[id] = scan.accesses.len
					scan.accesses << StackAccess{ inst: id, block: block, base: class.base, offset: class.offset, size: size, store: i.op == .store, lo: lo, hi: hi + size }
				} else if class.kind == .indexed {
					scan.unclassified++
					scan.escape(f, values, aligned, id, i.a, false, false)
				} else if class.kind in [.derived, .below] {
					scan.unclassified++
				}
				if i.op == .store { scan.escape(f, values, aligned, id, i.b, false, false) }
			} else if i.op == .call {
				call := &f.calls[int(i.imm)]
				sp := frame_class(values, snapshot_value(&call.state, ir.stack_register(f.abi)))
				for index, value in call.args {
					reg := if index < call.arg_regs.len { call.arg_regs[index] } else { -1 }
					if reg != ir.stack_register(f.abi) {
						scan.escape(f, values, aligned, id, value, false, saved.contains(reg))
					}
				}
				if call.indirect >= 0 {
					scan.escape(f, values, aligned, id, call.indirect, true, false)
				}
				if ir.stack_register(f.abi) in call.written_registers(f.abi) {
					scan.escapes << FrameEscape{ inst: id, designates: true }
				}
				scan.sites << call_frame_site(f, make_frame_site(id, block, .call, sp, aligned), int(i.imm))
			} else if i.op == .unknown {
				effect := &f.effects[int(i.imm)]
				mut stack := ir.stack_register(f.abi) in effect.writes
				for reg in effect.reads {
					if frame_class(values, snapshot_value(&effect.state, reg)).is_stack() {
						stack = true
					}
				}
				if stack { scan.escapes << FrameEscape{ inst: id, designates: true } }
			} else if i.op == .phi {
				for input in f.phis[int(i.imm)].inputs {
					if frame_class(values, input.value) != frame_class(values, id) {
						scan.escape(f, values, aligned, id, input.value, false, false)
					}
				}
			} else if f.instruction_is_pure(id) {
				result := frame_class(values, id)
				if result.kind in [.frame, .indexed] { continue }
				for operand in f.value_operands(id) {
					scan.escape(f, values, aligned, id, operand, result.kind != .none_, false)
				}
			} else {
				for operand in f.value_operands(id) {
					scan.escape(f, values, aligned, id, operand, false, false)
				}
			}
		}
		term := f.blocks[block].term
		if term.kind in [.ret, .tail_call, .indirect_jump, .invalid] {
			sp := frame_class(values, snapshot_value(&f.blocks[block].register_out, ir.stack_register(f.abi)))
			kind := if term.kind == .ret {
				FrameSiteKind.ret
			} else if term.kind == .tail_call {
				FrameSiteKind.tail_call
			} else {
				FrameSiteKind.indirect_jump
			}
			site := make_frame_site(-1, block, kind, sp, aligned)
			scan.sites << if term.kind == .tail_call {
				call_frame_site(f, site, term.site)
			} else {
				site
			}
			if term.kind == .tail_call {
				abi := if term.site >= 0 && term.site < f.calls.len {
					f.calls[term.site].effective_abi(f.abi)
				} else {
					f.abi
				}
				for reg in ir.call_input_registers(abi) {
					scan.escape(f, values, aligned, -1, snapshot_value(&f.blocks[block].register_out, reg), false, saved.contains(reg))
				}
			}
			if term.kind in [.tail_call, .indirect_jump] {
				scan.escape(f, values, aligned, -1, term.value, true, false)
			}
		}
	}
	// Sort scalar records by location, retaining an index into the original list.
	mut sorted := []AccessOrder{cap: scan.accesses.len}
	for index, access in scan.accesses { sorted << AccessOrder{access.lo, access.hi, index} }
	sorted.sort_with_compare(fn (a &AccessOrder, b &AccessOrder) int {
		if a.lo != b.lo { return if a.lo < b.lo { -1 } else { 1 } }
		if a.hi != b.hi { return if a.hi < b.hi { -1 } else { 1 } }
		return a.index - b.index
	})
	for access in sorted { scan.order << access.index }
	mut cursor := 0
	for cursor < scan.order.len {
		first := scan.accesses[scan.order[cursor]]
		mut slot := SlotData{ lo: first.lo, hi: first.hi, start_hi: first.lo, base: first.base, first: cursor }
		for cursor < scan.order.len {
			index := scan.order[cursor]
			access := scan.accesses[index]
			if access.lo >= slot.hi { break }
			scan.accesses[index].slot = scan.slots.len
			if access.hi > slot.hi { slot.hi = access.hi }
			if access.hi - access.size > slot.start_hi { slot.start_hi = access.hi - access.size }
			if slot.base != access.base { slot.base = -1 }
			if access.store { slot.stores++ } else { slot.loads++ }
			slot.len++
			cursor++
		}
		scan.slots << slot
	}
	return scan
}

struct AccessOrder {
	lo    i64
	hi    i64
	index int
}

fn (scan &FrameScan) slot_at(offset i64) int {
	mut lo := 0
	mut hi := scan.slots.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if scan.slots[mid].hi <= offset { lo = mid + 1 } else { hi = mid }
	}
	return if lo < scan.slots.len && scan.slots[lo].lo <= offset { lo } else { -1 }
}
