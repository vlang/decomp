// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translation of fd-analysis/src/interface/mod.rs.
module analysis

import ir

pub enum Evidence {
	proven
	likely
	asserted
}

pub fn (e Evidence) and(other Evidence) Evidence {
	return if e == .likely || other == .likely {
		Evidence.likely
	} else if e == .asserted || other == .asserted {
		Evidence.asserted
	} else {
		Evidence.proven
	}
}

pub struct ParamShape {
pub mut:
	present      u16
	likely       u16
	narrow       u16
	double       u16
	stack_slots  u8
	stack_unread u32
	// ARM stack parameters can be packed or contain sub-eight-byte HFA parts.
	// These bounded presentation facts retain their actual offsets and widths;
	// stack_bytes in the sound contract still describes the entire read area.
	stack_exact   bool
	stack_offsets [32]i64
	stack_bits    [32]u16
	variadic      bool
	al_guarded    bool
	extra         u16
	int_widths    u32
	unused        u16
}

pub fn (shape ParamShape) stack_offset(abi ir.Abi, slot int) i64 {
	if shape.stack_exact && slot >= 0 && slot < 32 { return shape.stack_offsets[slot] }
	return ir.stack_argument_offset(abi) + 8 * slot
}

pub fn (shape ParamShape) stack_width(slot int) int {
	if shape.stack_exact && slot >= 0 && slot < 32 { return int(shape.stack_bits[slot]) }
	return 64
}

pub fn argument_slot(abi ir.Abi, reg int) int {
	regs := ir.candidate_argument_registers(abi)
	for index, candidate in regs { if candidate == reg { return index } }
	return -1
}

pub fn slot_register(abi ir.Abi, slot int) int {
	regs := ir.candidate_argument_registers(abi)
	return if slot >= 0 && slot < regs.len { regs[slot] } else { -1 }
}

pub fn (shape ParamShape) registers(abi ir.Abi) RegisterSet {
	mut result := RegisterSet{}
	for slot in 0 .. 16 {
		if shape.present & (u16(1) << slot) != 0 { result.insert(slot_register(abi, slot)) }
	}
	return result
}

pub fn (shape ParamShape) ordered(abi ir.Abi) []int {
	mut result := []int{}
	ints := ir.argument_registers(abi).len
	if abi == .win64 {
		for slot in 0 .. ints {
			if shape.present & (u16(1) << slot) != 0 {
				result << slot
			} else if shape.present & (u16(1) << (ints + slot)) != 0 {
				result << ints + slot
			}
		}
	} else {
		for slot in 0 .. ir.candidate_argument_registers(abi).len {
			if shape.present & (u16(1) << slot) != 0 { result << slot }
		}
	}
	return result
}

pub enum ResultKind {
	unknown
	void_
	value
}

pub struct ResultShape {
pub mut:
	kind      ResultKind
	reg       int = -1
	bits      int
	evidence  Evidence
	forwarded bool
	weak      bool
}

// FunctionContract is the sound summary. Presentation guesses never narrow its
// read/write sets. It is copyable so program-wide fixed points own no IR values.
pub struct FunctionContract {
pub mut:
	abi         ir.Abi
	has_abi     bool
	known       bool
	reads       RegisterSet
	writes      RegisterSet
	clobbers    RegisterSet
	noreturn    bool
	balanced    bool
	stack_bytes u32
	read_widths u32
	// Explicit analyst storage can use registers outside the ABI parameter list.
	// Zero retains the inferred ABI-slot width; other values are asserted widths.
	storage_widths [ir.register_count]u8
	asserted       bool
	params         ParamShape
	result         ResultShape
	types          TypeShape
}

pub fn (contract FunctionContract) preserved(of RegisterSet) RegisterSet {
	return of.difference(contract.writes).difference(contract.clobbers)
}

pub fn (contract FunctionContract) read_bits(abi ir.Abi, reg int) int {
	if reg >= 0 && reg < ir.register_count && contract.storage_widths[reg] != 0 {
		return int(contract.storage_widths[reg])
	}
	slot := argument_slot(contract.effective_abi(abi), reg)
	if slot < 0 { return 64 }
	code := int(contract.read_widths >> (slot * 2)) & 3
	if ir.is_vector_register(reg) { return [64, 64, 32, 32][code] }
	return [64, 32, 16, 8][code]
}

pub fn (contract FunctionContract) effective_abi(fallback ir.Abi) ir.Abi {
	return if contract.has_abi { contract.abi } else { fallback }
}

pub fn bottom_contract(noreturn bool) FunctionContract {
	return FunctionContract{ known: true, noreturn: noreturn, read_widths: ~u32(0) }
}

pub fn opaque_contract(abi ir.Abi) FunctionContract {
	mut reads := callee_saved(abi)
	mut writes := RegisterSet{}
	mut clobbers := RegisterSet{}
	for reg in ir.caller_saved_registers(abi) {
		if ir.is_flag_register(reg) {
			clobbers.insert(reg)
		} else {
			reads.insert(reg)
			writes.insert(reg)
		}
	}
	return FunctionContract{ known: true, reads: reads, writes: writes, clobbers: clobbers, abi: abi, has_abi: true }
}

pub enum LocationKind {
	register
	stack
}

pub struct Location {
pub:
	kind   LocationKind
	reg    int = -1
	offset i64
}

pub enum ValueClass {
	int_
	pointer
	float_
}

pub struct ProtoParam implements IClone {
pub:
	loc   Location
	bits  int = 64
	class ValueClass
	name  string
}

pub enum VariadicRule {
	none_
	printf
	scanf
	open_flags
}

pub struct Prototype implements IClone {
pub:
	abi            ir.Abi
	has_abi        bool
	asserted       bool
	provenance     string
	name           string
	params         []ProtoParam
	variadic       bool
	rule           VariadicRule
	rule_parameter int
	flags_mask     u64
	result         ResultShape
	result_class   ValueClass
	noreturn       bool
	lifted         bool
	reads          RegisterSet
	writes         RegisterSet
	clobbers       RegisterSet
	evidence       Evidence
}

pub enum ResultDemand {
	unknown
	unused
	used
	used_proven
}

pub struct ResultDemands {
pub:
	int_result    ResultDemand
	vector_result ResultDemand
}

// Targets and prototypes are supplied by the pipeline; all maps are owned
// snapshots and borrowed during analysis. A site override identifies a proven
// indirect target without changing the original instruction's address.
pub struct InterfaceContext implements IClone {
pub:
	contracts        map[u64]FunctionContract
	prototypes       map[u64]Prototype
	site_prototypes  map[u64]Prototype
	site_targets     map[u64]u64
	site_abis        map[u64]ir.Abi
	site_returns     map[u64]bool
	presented        map[u64]FunctionContract
	opaque           map[u64]bool
	virtual_args     map[u64]u16
	strings          map[u64]string
	own              Prototype
	has_own          bool
	noreturn         bool
	written          RegisterSet
	has_written      bool
	unknown_writes   RegisterSet
	unknown_clobbers RegisterSet
	has_unknown_sets bool
	result_demand    ResultDemands
	weak_unread_void bool
	extra_params     u16
	verify           bool = true
}

pub struct Parameter implements IClone {
pub mut:
	loc      Location
	bits     int
	class    ValueClass
	evidence Evidence
	used     bool
	name     string
}

pub struct Argument implements IClone {
pub mut:
	loc             Location
	value           int = -1
	unread          bool
	has_slot        bool
	slot_offset     i64
	slot_size       int
	store           int = -1
	store_removable bool
	name            string
	bits            int
	likely_bits     int
}

pub enum CalleeKind {
	unknown
	summary
	prototype
}

pub enum ResultUse {
	none_
	forwarded
	likely
	semantic
}

pub struct CallArguments {
pub mut:
	asserted        bool
	call            int = -1
	block           int = -1
	address         u64
	tail            bool
	target          u64
	callee          CalleeKind
	args_start      int
	args_len        int
	shown_start     int
	shown_len       int
	variadic_from   int = -1
	evidence        Evidence
	results         [2]int = [-1, -1]!
	semantic        RegisterSet
	likely_use      RegisterSet
	proven_args     RegisterSet
	likely_args     RegisterSet
	forwards_result bool
	result_use      [2]ResultUse
	extra_passed    u16
	extra_constant  u16
	extra_set_again u16
	extra_prepared  u16
	extra_forwards  u32
	open            bool
	set_slots       u16
	presented       bool
	guessed         bool
}

pub struct FunctionResult {
pub mut:
	shape          ResultShape
	from_prototype bool
	by_demand      bool
	also           int = -1
	candidate      ResultShape
	has_candidate  bool
	unused_voids   bool
}

pub struct FunctionInterface implements IClone {
pub mut:
	params           []Parameter
	variadic         bool
	al_guarded       bool
	params_evidence  Evidence
	params_extra     RegisterSet
	params_extra_why u8
	result           FunctionResult
	calls            []CallArguments
	args             []Argument
	notes            []string
	check            string
	addresses        []u64
}

pub struct InterfaceStats {
pub mut:
	return_operands_removed   int
	variadic_operands_removed int
	tail_operands_removed     int
	calls                     int
	calls_summary             int
	calls_proto               int
	calls_unknown             int
	calls_proven              int
	changed                   bool
}

pub struct InterfaceFacts implements IClone {
pub mut:
	contract  FunctionContract
	interface FunctionInterface
	stats     InterfaceStats
}

fn width_code(mask u64, vector bool) u32 {
	mut top := 0
	for i in 0 .. 64 { if mask >> i != 0 { top = i + 1 } }
	if vector { return if top <= 32 { u32(2) } else { u32(1) } }
	return if top <= 8 {
		u32(3)
	} else if top <= 16 {
		u32(2)
	} else if top <= 32 {
		u32(1)
	} else {
		u32(0)
	}
}
