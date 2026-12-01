// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-pipeline/classflow.rs: a monotone, two-phase whole-program class solver.
// Scalar IDs name owned arenas; worklist subscriptions never borrow mutable IR.
module pipeline

import analysis

pub struct FlowMethod {
pub:
	class_id int
	offset   i64
	slot     int
	function int
}

pub struct ClassFlowContext implements IClone {
pub mut:
	primary_bases     []int
	sizes             []u32
	slots             []int
	polymorphic       []bool
	methods           []FlowMethod
	functions         map[u64]int
	globals           map[u64]u64
	known_callers     []bool
	method_candidates []bool
	itanium           bool
}

pub struct FlowAssignment {
pub:
	function int
	value    int // -1: result; -2: method receiver
	class_id int
}

pub struct FlowField {
pub:
	owner    int
	offset   u32
	class_id int
}

pub struct ClassFlowStats {
pub mut:
	records          int
	locals           int
	facts            int
	evaluations      int
	capped           int
	rounds_phase1    int
	rounds_total     int
	typed            int
	refined          int
	receivers        int
	results_typed    int
	methods          int
	methods_or_base  int
	functions        int
	narrowed         int
	downcasts        int
	fields           int
	fields_conflict  int
	globals          int
	derefs           int
	params           int
	params_conflict  int
	results          int
	results_conflict int
	beyond           int
}

pub struct ClassFlow implements IClone {
pub mut:
	assignments []FlowAssignment
	fields      []FlowField
	stats       ClassFlowStats
}

pub fn (solution &ClassFlow) of(function int) map[int]int {
	mut values := map[int]int{}
	for item in solution.assignments {
		if item.function == function { values[item.value] = item.class_id }
	}
	return values
}

struct FlowLocalRec {
	value         int
	class_id      int = -1
	this_         bool
	printed       bool
	signature     bool
	extent        u32
	slots         u32
	virtual_calls int
mut:
	params u16
}

struct FlowFactRec {
	kind     analysis.FlowKind
	local    int = -1
	object   int = -1
	callee   int = -1
	slot     int
	argument int
	offset   i64
	address  u64
	class_id int = -1
	constant u64
}

struct FlowRecord implements IClone {
mut:
	locals       []FlowLocalRec
	sources      []FlowFactRec
	sinks        []FlowFactRec
	result_class int = -1
	returns      bool
	frame        bool
	linked       bool
}

struct FlowDeref {
	slot   int
	offset u32
}

struct FlowCell {
	kind   int // 0 parameter, 1 result, 2 field, 3 global, 4 pointee in, 5 pointee out
	owner  int
	slot   int
	offset u64
}

fn (cell FlowCell) key() string { return '${cell.kind}:${cell.owner}:${cell.slot}:${cell.offset}' }

struct ClassFlowState {
mut:
	cells         map[string]int
	nodes         map[string]FlowCell
	readers       map[string][]int
	derefs        [][]FlowDeref
	code          map[u64][]int
	invalid_code  map[u64]bool
	queue         []int
	queued        []bool
	evaluations   []int
	unknown_sinks []bool
	reading       int = -1
	phase2        bool
	counting      bool
	stats         ClassFlowStats
}

// 0 is bottom (no information); 1 is top (conflicting or non-object value).
// A concrete class c is represented by c + 2. Top is absorbing.
fn flow_derives(ctx &ClassFlowContext, derived int, base int) bool {
	mut at := derived
	for _ in 0 .. 64 {
		if at == base { return true }
		if at < 0 || at >= ctx.primary_bases.len { return false }
		at = ctx.primary_bases[at]
	}
	return false
}

fn flow_join(ctx &ClassFlowContext, a int, b int) int {
	if a == b || b == 0 { return a }
	if a == 0 { return b }
	if a == 1 || b == 1 { return 1 }
	mut at := a - 2
	for _ in 0 .. 64 {
		if flow_derives(ctx, b - 2, at) { return at + 2 }
		if at < 0 || at >= ctx.primary_bases.len { break }
		at = ctx.primary_bases[at]
		if at < 0 { break }
	}
	return 1
}

fn flow_owner(ctx &ClassFlowContext, class_id int, offset u32) ?int {
	if class_id < 0 || class_id >= ctx.primary_bases.len { return none }
	if class_id < ctx.sizes.len && ctx.sizes[class_id] > 0 && u64(offset) + 8 > ctx.sizes[class_id] {
		return none
	}
	mut owner := class_id
	mut at := ctx.primary_bases[class_id]
	for _ in 0 .. 64 {
		if at < 0 || at >= ctx.primary_bases.len { break }
		if at < ctx.sizes.len && ctx.sizes[at] > 0 && offset < ctx.sizes[at] { owner = at }
		at = ctx.primary_bases[at]
	}
	return owner
}

fn flow_fits(ctx &ClassFlowContext, class_id int, local &FlowLocalRec) bool {
	if class_id < 0 || class_id >= ctx.primary_bases.len { return false }
	if class_id < ctx.sizes.len && ctx.sizes[class_id] > 0 && local.extent > ctx.sizes[class_id] {
		return false
	}
	count := if class_id < ctx.slots.len { ctx.slots[class_id] } else { 0 }
	if count == 0 && class_id < ctx.polymorphic.len && ctx.polymorphic[class_id] { return true }
	return local.slots <= u32(count)
}

fn flow_records(facts &[]analysis.TypeFacts, ctx &ClassFlowContext) []FlowRecord {
	mut records := []FlowRecord{len: facts.len}
	for index in 0 .. facts.len {
		types := &(*facts)[index]
		mut locals := map[int]int{}
		for i, local in types.flow_locals {
			locals[local.value] = i
			records[index].locals << FlowLocalRec{ value: local.value, class_id: local.class_id, this_: local.this_, printed: local.printed, signature: local.signature, extent: local.extent, slots: local.slots, virtual_calls: local.virtual_calls }
		}
		records[index].result_class = types.result_class
		for fact in types.flow {
			if fact.kind == .fresh { continue }
			local := locals[fact.value] or { -1 }
			object := locals[fact.object] or { -1 }
			callee := ctx.functions[fact.callee] or { -1 }
			if fact.kind in [.result, .argument, .argument_field, .argument_frame, .argument_global,
				.argument_other, .forward] && (callee < 0 || callee >= facts.len) {
				continue
			}
			if fact.kind in [.load, .store, .store_other, .copy, .virtual_result, .virtual_argument,
				.virtual_argument_other] && object < 0 {
				continue
			}
			if fact.kind in [.global_load, .global_store, .global_store_other, .global_store_constant,
				.code_result, .argument_global] && fact.address !in ctx.globals {
				continue
			}
			if fact.kind in [.virtual_result, .virtual_argument, .virtual_argument_other] && (fact.offset < 0 || fact.offset % 8 != 0 || fact.offset / 8 >= 65536 || fact.slot >= 65536) {
				continue
			}
			if !fact.without_local() && local < 0 { continue }
			if fact.kind in [.parameter, .argument, .argument_field, .argument_frame, .argument_global,
				.argument_other] && (fact.slot < 0 || fact.slot >= 8) {
				continue
			}
			if fact.kind in [.virtual_argument, .virtual_argument_other] && (fact.argument < 0 || fact.argument >= 8) {
				continue
			}
			item := FlowFactRec{
				kind:     fact.kind
				local:    if fact.without_local() {
					-1
				} else {
					local
				}
				object:   object
				callee:   callee
				slot:     fact.slot
				argument: fact.argument
				offset:   fact.offset
				address:  fact.address
				class_id: fact.class_id
				constant: fact.constant
			}
			if fact.is_source() {
				records[index].sources << item
			} else {
				records[index].sinks << item
			}
			if fact.kind == .parameter && local >= 0 && records[index].locals[local].class_id < 0 {
				records[index].locals[local].params |= u16(1) << fact.slot
			}
			if fact.kind in [.return_, .forward] { records[index].returns = true }
			if fact.kind in [.frame_store, .frame_store_other, .argument_frame] {
				records[index].frame = true
			}
			if fact.kind in [.copy, .load, .virtual_result, .frame_load] {
				records[index].linked = true
			}
		}
		records[index].sources.sort(a.local < b.local)
	}
	return records
}

fn normalize_derefs(mut list []FlowDeref) {
	list.sort_with_compare(fn (a &FlowDeref, b &FlowDeref) int {
		if a.slot != b.slot { return a.slot - b.slot }
		return if a.offset < b.offset {
			-1
		} else if a.offset > b.offset {
			1
		} else {
			0
		}
	})
	mut out := []FlowDeref{}
	mut previous := -1
	mut count := 0
	for item in list {
		if item.slot != previous {
			previous = item.slot
			count = 0
		}
		if out.len > 0 && out[out.len - 1] == item { continue }
		if count >= 32 { continue }
		out << item
		count++
	}
	list = out.clone()
}

fn flow_derefs(records &[]FlowRecord) [][]FlowDeref {
	mut result := [][]FlowDeref{len: records.len}
	for f in 0 .. records.len {
		r := &(*records)[f]
		mut facts := r.sources.clone()
		facts << r.sinks
		for fact in facts {
			if fact.kind !in [.load, .store, .store_other] || fact.object < 0 || fact.offset < 0 || fact.offset > 0xffffffff {
				continue
			}
			for slot in 0 .. analysis.flow_slots {
				if r.locals[fact.object].params & (u16(1) << slot) != 0 {
					result[f] << FlowDeref{slot, u32(fact.offset)}
				}
			}
		}
		normalize_derefs(mut result[f])
	}
	for _ in 0 .. 8 {
		mut changed := false
		for f in 0 .. records.len {
			r := &(*records)[f]
			for fact in r.sinks {
				if fact.kind !in [.argument, .argument_field] || fact.local < 0 || fact.callee < 0 {
					continue
				}
				old := result[f].clone()
				from := result[fact.callee].clone()
				for item in from {
					if item.slot != fact.slot { continue }
					for slot in 0 .. analysis.flow_slots {
						if r.locals[fact.local].params & (u16(1) << slot) != 0 {
							result[f] << FlowDeref{slot, item.offset + u32(fact.offset)}
						}
					}
				}
				normalize_derefs(mut result[f])
				changed = changed || old != result[f]
			}
		}
		if !changed { break }
	}
	return result
}

fn (mut state ClassFlowState) push(f int) {
	if f >= 0 && f < state.queued.len && !state.queued[f] {
		state.queue << f
		state.queued[f] = true
	}
}

fn (mut state ClassFlowState) read(cell FlowCell) int {
	key := cell.key()
	if state.reading >= 0 && state.reading !in state.readers[key] {
		state.readers[key] << state.reading
	}
	return state.cells[key]
}

fn (mut state ClassFlowState) write(ctx &ClassFlowContext, cell FlowCell, value int) {
	if value == 0 { return }
	key := cell.key()
	joined := flow_join(ctx, state.cells[key], value)
	if joined == state.cells[key] { return }
	state.cells[key] = joined
	state.nodes[key] = cell
	readers := state.readers[key].clone()
	for f in readers { state.push(f) }
}

fn (mut state ClassFlowState) object_read(ctx &ClassFlowContext, f int, r &FlowRecord, classes &[]int, local int, offset u32) int {
	if local < 0 || local >= r.locals.len { return 0 }
	mut value := 0
	if classes[local] >= 2 {
		if owner := flow_owner(ctx, classes[local] - 2, offset) {
			value = state.read(FlowCell{ kind: 2, owner: owner, offset: offset })
		} else if state.counting {
			state.stats.beyond++
		}
	}
	for slot in 0 .. analysis.flow_slots {
		if r.locals[local].params & (u16(1) << slot) == 0 { continue }
		if f < ctx.known_callers.len && ctx.known_callers[f] {
			value = flow_join(ctx, value, state.read(FlowCell{ kind: 4, owner: f, slot: slot, offset: offset }))
		}
		value = flow_join(ctx, value, state.read(FlowCell{ kind: 5, owner: f, slot: slot, offset: offset }))
	}
	return value
}

fn (mut state ClassFlowState) object_write(ctx &ClassFlowContext, f int, r &FlowRecord, classes &[]int, local int, offset u32, value int) {
	if local < 0 || local >= r.locals.len || value == 0 { return }
	if classes[local] >= 2 {
		if owner := flow_owner(ctx, classes[local] - 2, offset) {
			state.write(ctx, FlowCell{ kind: 2, owner: owner, offset: offset }, value)
		}
	}
	for slot in 0 .. analysis.flow_slots {
		if r.locals[local].params & (u16(1) << slot) != 0 {
			state.write(ctx, FlowCell{ kind: 5, owner: f, slot: slot, offset: offset }, value)
		}
	}
}

fn flow_implementations(ctx &ClassFlowContext, object int, slot int, offset i64) []int {
	if object < 2 { return []int{} }
	class_id := object - 2
	if offset == 0 && class_id < ctx.slots.len && ctx.slots[class_id] != 0 && slot >= ctx.slots[class_id] {
		return []int{}
	}
	mut functions := []int{}
	for method in ctx.methods {
		if method.slot == slot && method.offset == offset && flow_derives(ctx, method.class_id, class_id) && method.function !in functions {
			functions << method.function
		}
	}
	functions.sort()
	return functions
}

fn (mut state ClassFlowState) code_pointers(records &[]FlowRecord, ctx &ClassFlowContext) {
	for r in *records {
		for fact in r.sources {
			if fact.kind != .code_result || fact.address in state.code { continue }
			state.code[fact.address] = []int{}
			initial := ctx.globals[fact.address]
			if initial != 0 {
				if callee := ctx.functions[initial] {
					state.code[fact.address] << callee
				} else {
					state.invalid_code[fact.address] = true
				}
			}
		}
	}
	for r in *records {
		for fact in r.sinks {
			if fact.address !in state.code { continue }
			if fact.kind == .global_store_constant {
				if callee := ctx.functions[fact.constant] {
					if callee !in state.code[fact.address] { state.code[fact.address] << callee }
				} else {
					state.invalid_code[fact.address] = true
				}
			} else if fact.kind in [.global_store, .global_store_other, .argument_global] {
				state.invalid_code[fact.address] = true
			}
		}
	}
}

fn flow_local(classes &[]int, local int) int {
	return if local >= 0 && local < classes.len { classes[local] } else { 0 }
}

fn (mut state ClassFlowState) source(ctx &ClassFlowContext, f int, r &FlowRecord, fact FlowFactRec, classes &[]int, frame &map[i64]int) int {
	match fact.kind {
		.parameter {
			return if f < ctx.known_callers.len && ctx.known_callers[f] {
				state.read(FlowCell{ owner: f, slot: fact.slot })
			} else {
				0
			}
		}
		.copy { return flow_local(classes, fact.object) }
		.result { return state.read(FlowCell{ kind: 1, owner: fact.callee }) }
		.built { return if fact.class_id >= 0 { fact.class_id + 2 } else { 0 } }
		.unknown { return 1 }
		.load { return state.object_read(ctx, f, r, classes, fact.object, u32(fact.offset)) }
		.frame_load { return frame[fact.offset] }
		.global_load { return state.read(FlowCell{ kind: 3, offset: fact.address }) }
		.virtual_result {
			mut joined := 0
			for g in flow_implementations(ctx, flow_local(classes, fact.object), fact.slot, fact.offset) {
				joined = flow_join(ctx, joined, state.read(FlowCell{ kind: 1, owner: g }))
			}
			return joined
		}
		.code_result {
			if state.invalid_code[fact.address] || state.code[fact.address].len == 0 { return 1 }
			mut joined := 0
			functions := state.code[fact.address].clone()
			for g in functions {
				joined = flow_join(ctx, joined, state.read(FlowCell{ kind: 1, owner: g }))
			}
			return joined
		}
		else { return 0 }
	}
}

fn (mut state ClassFlowState) fill_frame(ctx &ClassFlowContext, r &FlowRecord, classes &[]int) map[i64]int {
	mut frame := map[i64]int{}
	for fact in r.sinks {
		if fact.kind in [.frame_store, .frame_store_other] {
			mut value := if fact.kind == .frame_store_other {
				1
			} else {
				flow_local(classes, fact.local)
			}
			if value == 0 && state.phase2 { value = 1 }
			frame[fact.offset] = flow_join(ctx, frame[fact.offset], value)
		} else if fact.kind == .argument_frame {
			for item in state.derefs[fact.callee] {
				if item.slot != fact.slot { continue }
				value := state.read(FlowCell{ kind: 5, owner: fact.callee, slot: fact.slot, offset: item.offset })
				at := i64(int(fact.offset) + int(item.offset))
				frame[at] = flow_join(ctx, frame[at], value)
			}
		}
	}
	return frame
}

fn (mut state ClassFlowState) connect_object(ctx &ClassFlowContext, f int, r &FlowRecord, classes &[]int, fact FlowFactRec) {
	for item in state.derefs[fact.callee] {
		if item.slot != fact.slot { continue }
		at := u32(fact.offset) + item.offset
		value := state.object_read(ctx, f, r, classes, fact.local, at)
		state.write(ctx, FlowCell{ kind: 4, owner: fact.callee, slot: fact.slot, offset: item.offset }, value)
		back := state.read(FlowCell{ kind: 5, owner: fact.callee, slot: fact.slot, offset: item.offset })
		state.object_write(ctx, f, r, classes, fact.local, at, back)
	}
}

fn (mut state ClassFlowState) propagate(ctx &ClassFlowContext, f int, r &FlowRecord, classes &[]int, frame &map[i64]int) {
	mut unknown := r.frame
	for fact in r.sinks {
		mut value := flow_local(classes, fact.local)
		if value == 0 && fact.local >= 0 {
			unknown = unknown || fact.kind in [.argument, .virtual_argument, .store, .frame_store,
				.global_store, .return_]
			if state.phase2 { value = 1 }
		}
		match fact.kind {
			.argument {
				state.write(ctx, FlowCell{ owner: fact.callee, slot: fact.slot }, value)
				state.connect_object(ctx, f, r, classes, fact)
			}
			.argument_field { state.connect_object(ctx, f, r, classes, fact) }
			.argument_other { state.write(ctx, FlowCell{ owner: fact.callee, slot: fact.slot }, 1) }
			.argument_frame {
				for item in state.derefs[fact.callee] {
					if item.slot != fact.slot { continue }
					at := i64(int(fact.offset) + int(item.offset))
					state.write(ctx, FlowCell{ kind: 4, owner: fact.callee, slot: fact.slot, offset: item.offset }, frame[at])
				}
			}
			.argument_global {
				for item in state.derefs[fact.callee] {
					if item.slot != fact.slot { continue }
					cell := FlowCell{ kind: 3, offset: fact.address + item.offset }
					incoming := state.read(cell)
					state.write(ctx, FlowCell{ kind: 4, owner: fact.callee, slot: fact.slot, offset: item.offset }, incoming)
					back := state.read(FlowCell{ kind: 5, owner: fact.callee, slot: fact.slot, offset: item.offset })
					state.write(ctx, cell, back)
				}
			}
			.virtual_argument, .virtual_argument_other {
				passed := if fact.kind == .virtual_argument_other { 1 } else { value }
				for g in flow_implementations(ctx, flow_local(classes, fact.object), fact.slot, fact.offset) {
					state.write(ctx, FlowCell{ owner: g, slot: fact.argument }, passed)
				}
			}
			.store { state.object_write(ctx, f, r, classes, fact.object, u32(fact.offset), value) }
			.store_other {
				state.object_write(ctx, f, r, classes, fact.object, u32(fact.offset), 1)
			}
			.global_store { state.write(ctx, FlowCell{ kind: 3, offset: fact.address }, value) }
			.global_store_other { state.write(ctx, FlowCell{ kind: 3, offset: fact.address }, 1) }
			.global_store_constant {
				if fact.constant !in ctx.functions {
					state.write(ctx, FlowCell{ kind: 3, offset: fact.address }, 1)
				}
			}
			.return_ { state.write(ctx, FlowCell{ kind: 1, owner: f }, value) }
			.return_other { state.write(ctx, FlowCell{ kind: 1, owner: f }, 1) }
			.forward {
				mut returned := state.read(FlowCell{ kind: 1, owner: fact.callee })
				unknown = unknown || returned == 0
				if state.phase2 && returned == 0 { returned = 1 }
				state.write(ctx, FlowCell{ kind: 1, owner: f }, returned)
			}
			else {}
		}
	}
	state.unknown_sinks[f] = unknown
}

fn (mut state ClassFlowState) evaluate(ctx &ClassFlowContext, f int, r &FlowRecord, propagate bool) []int {
	state.reading = if propagate { f } else { -1 }
	mut classes := []int{len: r.locals.len}
	mut frame := map[i64]int{}
	rounds := if r.frame || r.linked { 8 } else { 1 }
	for _ in 0 .. rounds {
		mut changed := false
		if r.frame {
			next := state.fill_frame(ctx, r, &classes)
			changed = next != frame
			frame = next.clone()
		}
		mut position := 0
		for i, local in r.locals {
			mut sources := 0
			for position < r.sources.len && r.sources[position].local < i { position++ }
			for position < r.sources.len && r.sources[position].local == i {
				from := state.source(ctx, f, r, r.sources[position], &classes, &frame)
				sources = flow_join(ctx, sources, from)
				position++
			}
			class_id := if local.this_ && local.class_id >= 0 {
				local.class_id + 2
			} else if local.class_id >= 0 && !(sources >= 2 && flow_derives(ctx, sources - 2, local.class_id)) {
				local.class_id + 2
			} else {
				sources
			}
			if classes[i] != class_id {
				classes[i] = class_id
				changed = true
			}
		}
		if !changed { break }
	}
	if propagate { state.propagate(ctx, f, r, &classes, &frame) }
	state.reading = -1
	return classes
}

// Phase one propagates available class evidence. Phase two also propagates the
// absence of evidence through sinks, withdrawing unsound singleton guesses.
pub fn solve_class_flow(facts &[]analysis.TypeFacts, ctx &ClassFlowContext) ClassFlow {
	records := flow_records(facts, ctx)
	mut state := ClassFlowState{ queued: []bool{len: records.len}, evaluations: []int{len: records.len}, unknown_sinks: []bool{len: records.len}, derefs: flow_derefs(&records) }
	state.code_pointers(&records, ctx)
	for f in 0 .. records.len {
		r := &records[f]
		if r.sources.len + r.sinks.len == 0 { continue }
		state.stats.records++
		state.stats.locals += r.locals.len
		state.stats.facts += r.sources.len + r.sinks.len
		for fact in r.sinks {
			if fact.kind == .argument_other {
				state.write(ctx, FlowCell{ owner: fact.callee, slot: fact.slot }, 1)
			}
			if fact.kind == .return_other { state.write(ctx, FlowCell{ kind: 1, owner: f }, 1) }
		}
	}
	for phase in 0 .. 2 {
		state.phase2 = phase == 1
		for f in 0 .. records.len { if phase == 0 || state.unknown_sinks[f] { state.push(f) } }
		for state.queue.len > 0 {
			batch := state.queue.clone()
			state.queue.clear()
			for f in batch {
				state.queued[f] = false
				if state.evaluations[f] >= 64 { continue }
				state.evaluations[f]++
				state.evaluate(ctx, f, &records[f], true)
			}
			state.stats.rounds_total++
		}
		if phase == 0 { state.stats.rounds_phase1 = state.stats.rounds_total }
	}
	mut solution := ClassFlow{}
	state.counting = true
	for f in 0 .. records.len {
		r := &records[f]
		classes := state.evaluate(ctx, f, r, false)
		mut assignments := []FlowAssignment{}
		mut signature := false
		mut receiver := false
		for i, local in r.locals {
			if classes[i] < 2 || !local.printed || local.this_ { continue }
			inferred := classes[i] - 2
			refines := local.class_id >= 0 && inferred != local.class_id && flow_derives(ctx, inferred, local.class_id)
			if local.class_id >= 0 && !refines { continue }
			mut class_id := inferred
			if !flow_fits(ctx, class_id, &local) {
				mut fitting := []int{}
				for d in 0 .. ctx.primary_bases.len {
					if flow_derives(ctx, d, class_id) && flow_fits(ctx, d, &local) { fitting << d }
				}
				mut minimal := []int{}
				for d in fitting {
					mut has_base := false
					for e in fitting {
						if d != e && flow_derives(ctx, d, e) {
							has_base = true
							break
						}
					}
					if !has_base { minimal << d }
				}
				if minimal.len == 1 && (local.class_id < 0 || flow_derives(ctx, minimal[0], local.class_id)) {
					class_id = minimal[0]
					state.stats.narrowed++
				} else {
					state.stats.downcasts++
					continue
				}
			}
			if refines { state.stats.refined++ } else { state.stats.typed++ }
			state.stats.receivers += local.virtual_calls
			receiver = receiver || local.virtual_calls > 0
			signature = signature || local.signature
			assignments << FlowAssignment{f, local.value, class_id}
			if f < ctx.method_candidates.len && ctx.method_candidates[f] && class_id == inferred {
				mut first := false
				mut returned := false
				for source in r.sources {
					if source.kind == .parameter && source.slot == 0 && source.local == i {
						first = true
					}
				}
				for sink in r.sinks {
					if sink.kind == .return_ && sink.local == i { returned = true }
				}
				base := ctx.primary_bases[class_id]
				own := base < 0 || (base < ctx.sizes.len && ctx.sizes[base] > 0 && local.extent > ctx.sizes[base]) || (base >= 0 && base < ctx.slots.len && ctx.slots[base] > 0 && local.slots > u32(ctx.slots[base]))
				if first && !(ctx.itanium && returned) {
					if own {
						assignments << FlowAssignment{f, -2, class_id}
						signature = true
						state.stats.methods++
					} else {
						state.stats.methods_or_base++
					}
				}
			}
		}
		returned := state.read(FlowCell{ kind: 1, owner: f })
		if returned >= 2 && r.returns && returned - 2 != r.result_class {
			assignments << FlowAssignment{f, -1, returned - 2}
			signature = true
			state.stats.results_typed++
		}
		if receiver || signature {
			solution.assignments << assignments
			state.stats.functions++
		}
	}
	for key, value in state.cells {
		node := state.nodes[key]
		match node.kind {
			0 {
				if node.owner < ctx.known_callers.len && ctx.known_callers[node.owner] {
					if value >= 2 {
						state.stats.params++
					} else if value == 1 {
						state.stats.params_conflict++
					}
				}
			}
			1 {
				if value >= 2 {
					state.stats.results++
				} else if value == 1 {
					state.stats.results_conflict++
				}
			}
			2 {
				if value >= 2 {
					solution.fields << FlowField{node.owner, u32(node.offset), value - 2}
					state.stats.fields++
				} else if value == 1 {
					state.stats.fields_conflict++
				}
			}
			3 {
				if value >= 2 { state.stats.globals++ }
			}
			4, 5 {
				if value >= 2 { state.stats.derefs++ }
			}
			else {}
		}
	}
	for count in state.evaluations {
		state.stats.evaluations += count
		if count >= 64 { state.stats.capped++ }
	}
	solution.assignments.sort_with_compare(fn (a &FlowAssignment, b &FlowAssignment) int {
		if a.function != b.function { return a.function - b.function }
		return a.value - b.value
	})
	solution.fields.sort_with_compare(fn (a &FlowField, b &FlowField) int {
		if a.owner != b.owner { return a.owner - b.owner }
		return if a.offset < b.offset {
			-1
		} else if a.offset > b.offset {
			1
		} else {
			0
		}
	})
	solution.stats = state.stats
	return solution
}
