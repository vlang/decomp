// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translated from fd-analysis/src/stack/frame.rs and stack/mod.rs.
module analysis

import ir

const register_set_words = (ir.register_count + 63) / 64

// RegisterSet is copyable; analysis facts never own aliases into a function.
pub struct RegisterSet {
pub mut:
	words [register_set_words]u64
}

pub fn (mut set RegisterSet) insert(reg int) {
	if reg >= 0 && reg < ir.register_count { set.words[reg / 64] |= u64(1) << (reg % 64) }
}

pub fn (mut set RegisterSet) remove(reg int) {
	if reg >= 0 && reg < ir.register_count { set.words[reg / 64] &= ~(u64(1) << (reg % 64)) }
}

pub fn (set RegisterSet) contains(reg int) bool {
	return reg >= 0 && reg < ir.register_count && set.words[reg / 64] & (u64(1) << (reg % 64)) != 0
}

pub fn (set RegisterSet) union(other RegisterSet) RegisterSet {
	mut result := set
	for i in 0 .. register_set_words { result.words[i] |= other.words[i] }
	return result
}

pub fn (set RegisterSet) intersection(other RegisterSet) RegisterSet {
	mut result := set
	for i in 0 .. register_set_words { result.words[i] &= other.words[i] }
	return result
}

pub fn (set RegisterSet) difference(other RegisterSet) RegisterSet {
	mut result := set
	for i in 0 .. register_set_words { result.words[i] &= ~other.words[i] }
	return result
}

pub fn (set RegisterSet) empty() bool {
	for word in set.words { if word != 0 { return false } }
	return true
}

pub fn (set RegisterSet) registers() []int {
	mut result := []int{}
	for reg in 0 .. ir.register_count { if set.contains(reg) { result << reg } }
	return result
}

fn callee_saved(abi ir.Abi) RegisterSet {
	mut result := RegisterSet{}
	for reg in ir.callee_saved_registers(abi) { result.insert(reg) }
	return result
}

fn shadow_bytes(abi ir.Abi) i64 { return if abi == .win64 { i64(32) } else { i64(0) } }

// written_registers is the register-form bound used when SSA has omitted a
// snapshot entry: an absent value is preserved only when no instruction writes it.
pub fn written_registers(f &ir.Function) RegisterSet {
	mut out := RegisterSet{}
	for inst in f.insts {
		if inst.op == .set_reg {
			out.insert(inst.reg)
		} else if inst.op == .call && int(inst.imm) < f.calls.len {
			for reg in f.calls[int(inst.imm)].written_registers(f.abi) { out.insert(reg) }
		} else if inst.op == .unknown && int(inst.imm) < f.effects.len {
			for reg in f.effects[int(inst.imm)].writes { out.insert(reg) }
		}
	}
	for block in f.blocks {
		if block.term.kind == .tail_call {
			if block.term.site >= 0 && block.term.site < f.calls.len {
				site := &f.calls[block.term.site]
				for reg in site.written_registers(f.abi) { out.insert(reg) }
			} else {
				for reg in ir.caller_saved_registers(f.abi) { out.insert(reg) }
			}
		}
	}
	return out
}

pub enum EscapeRule {
	whole_frame
	floor
}

pub enum FrameValueKind {
	top
	none_
	frame
	indexed
	below
	derived
}

// base zero is the entry stack pointer, base k+1 an aligned_bases[k].
pub struct FrameValue {
pub:
	kind        FrameValueKind = .none_
	base        int
	offset      i64
	nonnegative bool
}

pub fn (value FrameValue) is_stack() bool {
	return value.kind in [.frame, .indexed, .below, .derived]
}

pub struct AlignedBase {
pub:
	inst int
	lo   i64
	hi   i64
}

pub enum MemoryReason {
	none_
	aligned
	return_address
	shape
	escaped
	below_call
	entry_loop
	unsupported_width
}

pub enum SlotKind {
	promoted
	saved
	canary
	memory
}

pub enum FrameArea {
	local
	return_address
	home
	incoming
}

pub enum StackBalance {
	balanced
	offset
	unknown
}

pub struct FrameSlot {
pub mut:
	base           int // -1: overlapping accesses use different bases
	offset         i64
	size           int
	kind           SlotKind = .memory
	reason         MemoryReason
	saved_register int = -1
	area           FrameArea
	loads          int
	stores         int
	outgoing       bool
}

pub struct StackAccess {
pub mut:
	inst   int
	block  int
	base   int
	offset i64
	size   int
	store  bool
	lo     i64
	hi     i64
	slot   int = -1
}

pub struct StackInput {
pub:
	offset i64
	size   int
	area   FrameArea
	load   int = -1
}

pub struct StackArgument {
pub:
	offset        i64
	size          int
	value         int = -1
	store         int = -1
	only_argument bool
}

pub struct CallFrame {
pub:
	inst       int = -1
	block      int
	sp_known   bool
	sp         i64
	relative   bool
	written    u32
	args_start int
	args_len   int
	area_end   i64
}

pub struct ExitFrame {
pub:
	block     int
	tail_call bool
	balance   StackBalance = .unknown
	offset    i64
	preserved RegisterSet
	clobbered RegisterSet
	restored  RegisterSet
}

pub enum CanarySourceKind {
	tls
	global
	indirect
}

pub struct CanarySource {
pub:
	kind          CanarySourceKind
	base_register int = -1
	address       u64
}

pub struct Canary {
pub:
	found    bool
	offset   i64
	checks   int
	source   CanarySource
	has_mask bool
	mask     i64
}

pub struct StackPremises {
pub mut:
	call_frame     bool
	compiler_slots bool
	reloaded_saves bool
	escape_floor   bool
	protector      bool
}

pub struct StackContext implements IClone {
pub:
	escape_rule     EscapeRule
	canary_sources  []CanarySource
	canary_checks   []u64
	remove_canaries bool = true
	promote         bool = true
	// Bounding the dense liveness representation follows the upstream cut-off.
	max_liveness_words int = 1 << 22
}

pub struct StackStats {
pub mut:
	accesses_promoted     int
	accesses_memory       int
	accesses_unclassified int
	slots_promoted        int
	slots_saved           int
	slots_memory          int
	loads_replaced        int
	stores_removed        int
	stores_kept           int
	params_added          int
	escapes               int
	canaries              int
	changed               bool
	cut_off               bool
}

pub struct FrameInfo implements IClone {
pub mut:
	frame_size            u64
	dynamic               bool
	aligned_bases         []AlignedBase
	slots                 []FrameSlot
	accesses              []StackAccess
	addresses             []FrameValue
	escaped               bool
	escape_floor_known    bool
	escape_floor          i64
	unclassified_accesses int
	preserved             RegisterSet
	exits                 []ExitFrame
	balanced              bool
	calls                 []CallFrame
	tail_calls            []CallFrame
	stack_args            []StackArgument
	inputs                []StackInput
	canary                Canary
	premises              StackPremises
	diagnostics           []string
	stats                 StackStats
}

pub fn (frame &FrameInfo) slot_at(offset i64) int {
	for i, slot in frame.slots {
		if slot.base == 0 && offset >= slot.offset && offset < slot.offset + slot.size { return i }
	}
	return -1
}

pub fn (frame &FrameInfo) private_byte(offset i64) bool {
	for slot in frame.slots {
		if slot.base == 0 && slot.kind in [.promoted, .saved, .canary] && offset >= slot.offset && offset < slot.offset + slot.size {
			return true
		}
	}
	return false
}

fn frame_area(offset i64, abi ir.Abi) FrameArea {
	return if offset < 0 {
		.local
	} else if offset < ir.return_address_size(abi) {
		.return_address
	} else if offset < ir.stack_argument_offset(abi) {
		.home
	} else {
		.incoming
	}
}
