// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
// fd-pipeline/src/demand.rs: monotone caller evidence, separate from sound contracts.
module pipeline

import analysis
import discover
import image
import ir

pub struct ResultUse {
pub:
	callee int
	uses   [2]analysis.ResultUse
}

pub struct ExtraUse {
pub:
	callee int
	masks  [6]u16 // set, constant, prepared, set-again, forwarded low/high
}

pub struct CallGuess {
pub:
	callee    int
	guessed   u16
	forwarded u16
	set       u16
	stack     u8
	presented bool
}

pub struct KindUse {
pub:
	callee       int
	pointer_args u16
	other_args   u16
	result       u8 // 1 pointer, 2 nonpointer, 0 unknown
}

pub struct KindDemand {
pub:
	result_pointer     bool
	parameter_pointers u16
}

pub struct VirtualDemandUse {
pub:
	class_id int
	offset   i64
	slot     u32
	uses     [2]analysis.ResultUse
}

pub struct DemandRecord implements IClone {
pub mut:
	active       bool
	uses         []ResultUse
	extra        []ExtraUse
	guesses      []CallGuess
	taken        []int
	kinds        []KindUse
	virtual_uses []VirtualDemandUse
	sensitive    int = -1
}

pub struct SlotUse {
pub:
	caller int
	uses   [2]analysis.ResultUse
}

pub struct SlotFamily implements IClone {
pub:
	members []int
	uses    []SlotUse
}

pub struct Demands implements IClone {
pub mut:
	results       []analysis.ResultDemands
	complete      []bool
	slot_void     []bool
	kinds         []KindDemand
	extra         []u16
	present_again []bool
}

fn demand_record(program &discover.Program, iface &analysis.FunctionInterface, abi ir.Abi) DemandRecord {
	mut record := DemandRecord{ active: true }
	fill_demand_record(program, iface, abi, mut record)
	return record
}

fn fill_demand_record(program &discover.Program, iface &analysis.FunctionInterface, abi ir.Abi, mut record DemandRecord) {
	mut by_address := map[u64]int{}
	for i in 0 .. program.functions.len { by_address[program.functions[i].address] = i }
	for call in iface.calls {
		callee := by_address[call.target] or { continue }
		record.uses << ResultUse{callee, call.result_use}
		masks := [call.extra_passed, call.extra_constant, call.extra_prepared, call.extra_set_again,
			u16(call.extra_forwards), u16(call.extra_forwards >> 16)]!
		if masks.any(it != 0) { record.extra << ExtraUse{callee, masks} }
		if call.guessed || call.presented {
			mut guessed := u16(0)
			mut forwarded := u16(0)
			mut stack := u8(0)
			for index in call.shown_start .. call.shown_start + call.shown_len {
				if index < 0 || index >= iface.args.len { continue }
				arg := &iface.args[index]
				if arg.loc.kind == .stack {
					if stack < 255 { stack++ }
					continue
				}
				slot := analysis.argument_slot(abi, arg.loc.reg)
				if slot >= 0 && slot < 16 { guessed |= u16(1) << slot }
			}
			for slot in 0 .. 8 {
				from := (call.extra_forwards >> (4 * slot)) & 15
				if from & 7 == u32(slot + 1) { forwarded |= u16(1) << slot }
			}
			record.guesses << CallGuess{ callee: callee, guessed: guessed, forwarded: forwarded, set: call.set_slots, stack: stack, presented: call.presented }
		}
	}
	for address in iface.addresses {
		if function := by_address[address] {
			if function !in record.taken { record.taken << function }
		}
	}
	result := iface.result
	if !result.from_prototype && result.shape.kind == .value && result.shape.evidence == .likely {
		record.sensitive = if ir.is_vector_register(result.shape.reg) { 1 } else { 0 }
	} else if result.has_candidate {
		record.sensitive = 2
	} else if result.unused_voids {
		record.sensitive = 3
	}
}

fn record_kind_uses(program &discover.Program, types &analysis.TypeFacts, mut record DemandRecord) {
	mut by_address := map[u64]int{}
	for index in 0 .. program.functions.len { by_address[program.functions[index].address] = index }
	for call in types.calls {
		callee := by_address[call.target] or { continue }
		result := if !call.result_known {
			u8(0)
		} else if call.result_ptr {
			u8(1)
		} else {
			u8(2)
		}
		if call.ptr_args | call.other_args != 0 || result != 0 {
			record.kinds << KindUse{ callee: callee, pointer_args: call.ptr_args, other_args: call.other_args, result: result }
		}
	}
}

fn new_kind_demands(abi ir.Abi, contract analysis.FunctionContract, demand KindDemand) KindDemand {
	result := contract.result
	result_pointer := demand.result_pointer && contract.types.result == .unknown && result.kind == .value && result.bits == 64 && ir.is_integer_register(result.reg) && result.reg in ir.result_registers(abi)
	mut parameters := u16(0)
	for slot in 0 .. ir.argument_registers(abi).len {
		if demand.parameter_pointers & contract.params.present & (u16(1) << slot) != 0 && contract.types.kind(slot) == .unknown {
			parameters |= u16(1) << slot
		}
	}
	return KindDemand{result_pointer, parameters}
}

pub fn kind_demands(count int, records &[]DemandRecord) []KindDemand {
	mut pointer_results := []bool{len: count}
	mut other_results := []bool{len: count}
	mut pointers := []u16{len: count}
	mut others := []u16{len: count}
	for record in *records {
		if !record.active { continue }
		for kind in record.kinds {
			if kind.callee < 0 || kind.callee >= count { continue }
			if kind.result == 1 { pointer_results[kind.callee] = true }
			if kind.result == 2 { other_results[kind.callee] = true }
			pointers[kind.callee] |= kind.pointer_args
			others[kind.callee] |= kind.other_args
		}
	}
	mut result := []KindDemand{len: count}
	for i in 0 .. count {
		result[i] = KindDemand{pointer_results[i] && !other_results[i], pointers[i] & ~others[i]}
	}
	return result
}

struct ForwardEdge {
	callee int
	caller int
	class  int
}

pub fn result_demands(program &discover.Program, img &image.Image, records &[]DemandRecord, prints &[]bool, proven_void &[]bool, agree bool, slots &[]SlotFamily) Demands {
	mut result := Demands{}
	fill_result_demands(program, img, records, prints, proven_void, agree, slots, mut result)
	return result
}

fn fill_result_demands(program &discover.Program, img &image.Image, records &[]DemandRecord, prints &[]bool, proven_void &[]bool, agree bool, slots &[]SlotFamily, mut result Demands) {
	n := program.functions.len
	mut by_address := map[u64]int{}
	for i, function in program.functions { by_address[function.address] = i }
	mut open := []bool{len: n}
	mut callers := []bool{len: n}
	mut levels := [][]analysis.ResultUse{len: 2, init: []analysis.ResultUse{len: n + slots.len}}
	mut edges := []ForwardEdge{}
	for exported in img.exports { if index := by_address[exported.address] { open[index] = true } }
	for entry in img.entries { if index := by_address[entry.address] { open[index] = true } }
	if index := by_address[img.entry] { open[index] = true }
	for pointer in img.pointers { if index := by_address[pointer.target] { open[index] = true } }
	for caller in 0 .. n {
		if caller >= records.len || !records[caller].active {
			for call in program.functions[caller].calls {
				if index := by_address[call.target] { open[index] = true }
			}
			for block in program.functions[caller].blocks {
				for edge in block.edges {
					if index := by_address[edge.target] {
						if index != caller { open[index] = true }
					}
				}
			}
			continue
		}
		record := records[caller].clone()
		for taken in record.taken { if taken >= 0 && taken < n { open[taken] = true } }
		for call in record.uses {
			if call.callee < 0 || call.callee >= n { continue }
			callers[call.callee] = true
			for class, use in call.uses {
				if use == .forwarded {
					edges << ForwardEdge{call.callee, caller, class}
				} else if int(use) > int(levels[class][call.callee]) {
					levels[class][call.callee] = use
				}
			}
		}
	}
	result.complete = []bool{len: n}
	for i in 0 .. n { result.complete[i] = !open[i] && callers[i] }
	mut families := []int{len: n}
	for slot in *slots {
		for member in slot.members { if member >= 0 && member < n { families[member]++ } }
	}
	result.slot_void = []bool{len: n}
	for family, slot in *slots {
		mut is_void := false
		mut shows_value := false
		for member in slot.members {
			if member >= 0 && member < proven_void.len && proven_void[member] { is_void = true }
			if member >= 0 && member < prints.len && prints[member] { shows_value = true }
		}
		if is_void {
			for member in slot.members {
				if member >= 0 && member < n { result.slot_void[member] = agree }
			}
			continue
		}
		for use in slot.uses {
			for class in 0 .. 2 {
				if use.uses[class] == .semantic { levels[class][n + family] = .likely }
			}
		}
		if shows_value { levels[0][n + family] = .likely }
		for member in slot.members {
			if member >= 0 && member < n && families[member] == 1 {
				edges << ForwardEdge{member, n + family, 0}
				edges << ForwardEdge{member, n + family, 1}
			}
		}
	}
	mut demands := [][]analysis.ResultDemand{len: 2, init: []analysis.ResultDemand{len: n}}
	for class in 0 .. 2 {
		if class == 0 {
			for edge in edges {
				if edge.class == 0 && edge.caller < prints.len && prints[edge.caller] && int(levels[class][edge.callee]) < int(analysis.ResultUse.likely) {
					levels[class][edge.callee] = .likely
				}
			}
		}
		for {
			mut changed := false
			for edge in edges {
				if edge.class == class && int(levels[class][edge.caller]) > int(levels[class][edge.callee]) {
					levels[class][edge.callee] = levels[class][edge.caller]
					changed = true
				}
			}
			if !changed { break }
		}
		mut unused := []bool{len: n + slots.len}
		for i in 0 .. n { unused[i] = levels[class][i] == .none_ && result.complete[i] }
		for {
			mut changed := false
			for edge in edges {
				if edge.class == class && unused[edge.callee] && !unused[edge.caller] {
					unused[edge.callee] = false
					changed = true
				}
			}
			if !changed { break }
		}
		for i in 0 .. n {
			demands[class][i] = if levels[class][i] == .semantic {
				analysis.ResultDemand.used_proven
			} else if levels[class][i] == .likely {
				analysis.ResultDemand.used
			} else if unused[i] {
				analysis.ResultDemand.unused
			} else {
				analysis.ResultDemand.unknown
			}
		}
	}
	result.results = []analysis.ResultDemands{len: n}
	for i in 0 .. n {
		result.results[i] = analysis.ResultDemands{
			int_result:    if demands[0][i] == .unknown && result.slot_void[i] {
				analysis.ResultDemand.unused
			} else {
				demands[0][i]
			}
			vector_result: demands[1][i]
		}
	}
	result.kinds = kind_demands(n, records)
}

struct PassedValue {
	callee  int
	caller  int
	slot    int
	from    int
	counted bool
}

fn holds_parameter(abi ir.Abi, summaries &[]analysis.FunctionContract, gained &[]u16, function int, slot int) bool {
	if function < 0 || function >= summaries.len || function >= gained.len || slot < 0 || slot >= 16 || !summaries[function].known {
		return false
	}
	present := summaries[function].params.present | gained[function]
	ints := ir.argument_registers(abi).len
	return present & (u16(1) << slot) != 0 || (abi == .win64 && ints + slot < 16 && present & (u16(1) << (ints + slot)) != 0)
}

pub fn passed_on_params(abi ir.Abi, summaries &[]analysis.FunctionContract, records &[]DemandRecord, callers_apart bool, mut gained []u16) {
	n := if summaries.len < gained.len { summaries.len } else { gained.len }
	ints := ir.argument_registers(abi).len
	mut sites := []u32{len: n}
	mut counts := [][8][3]u32{len: n}
	mut forwards := []PassedValue{}
	for caller, record in *records {
		if caller >= n || !record.active { continue }
		for call in record.uses { if call.callee >= 0 && call.callee < n { sites[call.callee]++ } }
		for extra in record.extra {
			if extra.callee < 0 || extra.callee >= n { continue }
			set := extra.masks[0] | if callers_apart { extra.masks[3] } else { u16(0) }
			constants := extra.masks[1]
			prepared := if callers_apart { extra.masks[2] } else { u16(0) }
			moved := u32(extra.masks[4]) | u32(extra.masks[5]) << 16
			for slot in 0 .. ints {
				from := (moved >> (4 * slot)) & 15
				strong := from & 7 != 0 && from & 8 == 0
				if set & (u16(1) << slot) != 0 {
					counts[extra.callee][slot][0]++
				} else if constants & (u16(1) << slot) != 0 {
					counts[extra.callee][slot][1]++
				} else if prepared & (u16(1) << slot) != 0 && !strong {
					counts[extra.callee][slot][2]++
				}
				if strong {
					forwards << PassedValue{extra.callee, caller, slot, int(from & 7) - 1, (set | constants) & (u16(1) << slot) != 0}
				}
			}
		}
	}
	for _ in 0 .. 16 {
		mut passed := [][8]u32{len: n}
		for forward in forwards {
			if callers_apart && !forward.counted && holds_parameter(abi, summaries, &gained, forward.caller, forward.from) {
				passed[forward.callee][forward.slot]++
			}
		}
		mut changed := false
		for f in 0 .. n {
			if !summaries[f].known { continue }
			shape := summaries[f].params
			if shape.extra == 0 || shape.variadic || sites[f] < u32(if callers_apart {
				1
			} else {
				2
			}) {
				continue
			}
			mut start := 0
			for slot in 0 .. ints {
				if holds_parameter(abi, summaries, &gained, f, slot) { start = slot + 1 }
			}
			for slot in start .. ints {
				count := counts[f][slot]
				if shape.extra & (u16(1) << slot) == 0 || count[0] + passed[f][slot] < 1 || count[0] + count[1] + count[2] + passed[f][slot] != sites[f] {
					break
				}
				gained[f] |= u16(1) << slot
				changed = true
			}
		}
		for forward in forwards {
			shape := summaries[forward.caller].params
			if gained[forward.callee] & (u16(1) << forward.slot) != 0 && !holds_parameter(abi, summaries, &gained, forward.caller, forward.from) && shape.extra & (u16(1) << forward.from) != 0 && !shape.variadic {
				gained[forward.caller] |= u16(1) << forward.from
				changed = true
			}
		}
		if !changed { break }
	}
}

pub fn forwarded_params(abi ir.Abi, schedule &Schedule, summaries &[]analysis.FunctionContract, records &[]DemandRecord, mut extra []u16) {
	ints := ir.argument_registers(abi).len
	for f in 0 .. summaries.len {
		if f >= records.len || f >= extra.len || !records[f].active || !summaries[f].known {
			continue
		}
		shape := summaries[f].params
		mut open := shape.extra & ~extra[f] & u16((u32(1) << ints) - 1)
		if shape.variadic || open == 0 { continue }
		if abi == .win64 {
			for position in 0 .. ints {
				if shape.present & ((u16(1) << position) | (u16(1) << (ints + position))) != 0 {
					open &= ~(u16(1) << position)
				}
			}
		}
		own := schedule.component_of[f]
		for guess in records[f].guesses {
			g := guess.callee
			if g < 0 || g >= summaries.len || own < 0 || schedule.component_of[g] != own || !summaries[g].known {
				continue
			}
			callee := summaries[g]
			mut read := u16(0)
			for slot in 0 .. ints {
				if callee.reads.contains(analysis.slot_register(abi, slot)) {
					read |= u16(1) << slot
				}
			}
			gain := guess.forwarded & callee.params.present & ~callee.params.likely & read & open
			extra[f] |= gain
			open &= ~gain
		}
	}
}

pub fn presented_reruns(abi ir.Abi, schedule &Schedule, summaries &[]analysis.FunctionContract, records &[]DemandRecord, extra &[]u16) []bool {
	mut result := []bool{len: summaries.len}
	for f in 0 .. summaries.len {
		if f >= records.len || !records[f].active || schedule.component_of[f] < 0 { continue }
		for guess in records[f].guesses {
			g := guess.callee
			if g < 0 || g >= summaries.len || guess.presented || schedule.component_of[g] != schedule.component_of[f] {
				continue
			}
			if !summaries[g].known || summaries[g].params.variadic { continue }
			gained := if g < extra.len { extra[g] } else { u16(0) }
			if presented_differs(abi, summaries[g], gained, guess) {
				result[f] = true
				break
			}
		}
	}
	return result
}

fn presented_differs(abi ir.Abi, callee analysis.FunctionContract, gained u16, guess CallGuess) bool {
	shape := callee.params
	present := shape.present | gained
	if guess.stack != shape.stack_slots { return true }
	for slot in 0 .. 16 {
		if present & guess.guessed & (u16(1) << slot) != 0 && !callee.reads.contains(analysis.slot_register(abi, slot)) && guess.set & (u16(1) << slot) == 0 {
			return true
		}
	}
	mut shown := present
	if abi != .win64 && shape.stack_slots == 0 {
		ints := ir.argument_registers(abi).len
		mut top := 0
		for slot in 0 .. ints { if present & (u16(1) << slot) != 0 { top = slot + 1 } }
		for slot in top .. ints {
			if guess.set & (u16(1) << slot) == 0 { break }
			shown |= u16(1) << slot
		}
	}
	return shown != guess.guessed
}

fn record_virtual_uses(types &analysis.TypeFacts, iface &analysis.FunctionInterface, mut record DemandRecord) {
	for site in types.virtual_calls {
		if site.class_id < 0 { continue }
		for call in iface.calls {
			if call.call == site.call && call.block == site.block {
				record.virtual_uses << VirtualDemandUse{site.class_id, site.offset, site.slot, call.result_use}
				break
			}
		}
	}
}
