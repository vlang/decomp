// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Observable execution traces and the deterministic oracle from fd-ir/interp.rs.
module ir

pub enum EvalEventKind {
	store
	call
	unknown
	intrinsic
	return_event
	tail_call
	indirect_jump
	trap
	no_return
	unreachable
	step_limit
	malformed
}

pub struct EvalEvent implements IClone {
pub mut:
	kind    EvalEventKind
	address u64
	target  u64
	direct  u64
	value   u64
	bits    int
	detail  string
	regs    []int
	values  []u64
}

pub struct EvalTrace implements IClone {
pub mut:
	events  []EvalEvent
	steps   int
	failure string
mut:
	enabled bool
	effects u64
}

pub struct TraceCompare {
pub:
	common_registers_only bool
	ignore_stores         bool
	ignore_store_start    u64
	ignore_store_end      u64
	dropped_clobbers      bool
	seed                  u64
	ignore_registers      [register_count]bool
}

pub fn (trace &EvalTrace) step_limited() bool {
	return trace.events.len > 0 && trace.events.last().kind == .step_limit
}

pub fn (event &EvalEvent) describe() string {
	mut text := '${event.kind}'
	match event.kind {
		.store { text += ' ${event.bits}:${event.value:x} at 0x${event.target:x}' }
		.call, .tail_call, .indirect_jump { text += ' 0x${event.target:x}' }
		.trap, .unknown, .intrinsic, .malformed { text += ' ${event.detail}' }
		.return_event { text += ' 0x${event.value:x}' }
		else {}
	}
	for index, reg in event.regs {
		text += ' ${register_name(reg)}=0x${event.values[index]:x}'
	}
	return text
}

fn trace_kept(event &EvalEvent, options &TraceCompare) bool {
	return event.kind != .store || !options.ignore_stores || event.target < options.ignore_store_start || event.target >= options.ignore_store_end
}

// first_difference compares observations, not instruction provenance or value IDs.
pub fn (left &EvalTrace) first_difference(right &EvalTrace, options &TraceCompare) ?string {
	mut a := 0
	mut b := 0
	mut index := 0
	for {
		for a < left.events.len && !trace_kept(&left.events[a], options) { a++ }
		for b < right.events.len && !trace_kept(&right.events[b], options) { b++ }
		if a == left.events.len && b == right.events.len { return none }
		if a == left.events.len {
			return 'event ${index}: left ends, right has ${right.events[b].describe()}'
		}
		if b == right.events.len {
			return 'event ${index}: left has ${left.events[a].describe()}, right ends'
		}
		if reason := event_difference(&left.events[a], &right.events[b], options) {
			return 'event ${index}: ${reason}\n  left: ${left.events[a].describe()}\n  right: ${right.events[b].describe()}'
		}
		a++
		b++
		index++
	}
	return none
}

fn event_difference(a &EvalEvent, b &EvalEvent, options &TraceCompare) ?string {
	if a.kind != b.kind { return 'different event kinds' }
	match a.kind {
		.store {
			if a.target != b.target { return 'stores at different addresses' }
			if a.value != b.value || a.bits != b.bits {
				return 'stores of different values or widths'
			}
		}
		.call, .tail_call, .indirect_jump {
			if a.target != b.target || (a.direct != 0 && b.direct != 0 && a.direct != b.direct) {
				return 'different targets'
			}
		}
		.return_event {
			if a.value != b.value { return 'different return values' }
		}
		.trap, .unknown, .malformed {
			if a.detail != b.detail { return 'different effect or trap kinds' }
		}
		.intrinsic {
			if a.detail != b.detail || a.values != b.values {
				return 'different intrinsic or arguments'
			}
		}
		else {}
	}
	allow_clobbers := options.dropped_clobbers && a.kind in [.call, .tail_call]
	if !options.common_registers_only {
		mut next := 0
		for index, reg in a.regs {
			if reg >= 0 && options.ignore_registers[reg] { continue }
			for next < b.regs.len && b.regs[next] >= 0 && options.ignore_registers[b.regs[next]] {
				next++
			}
			if next < b.regs.len && b.regs[next] == reg {
				next++
			} else if !allow_clobbers || reg < 0 || a.values[index] != clobber_value(options.seed, reg, register_bits(reg)) {
				return 'snapshots list different registers'
			}
		}
		for next < b.regs.len && b.regs[next] >= 0 && options.ignore_registers[b.regs[next]] {
			next++
		}
		if next != b.regs.len { return 'snapshots list different registers' }
	}
	for index, reg in a.regs {
		if reg >= 0 && options.ignore_registers[reg] { continue }
		at := b.regs.index(reg)
		if at >= 0 && a.values[index] != b.values[at] {
			return '${register_name(reg)} has different values'
		}
	}
	return none
}

pub fn clobber_value(seed u64, reg int, bits int) u64 {
	return oracle_mix(seed ^ (u64(reg + 1) ^ u64(0x40e37ad85d137ad9))) & width_mask(bits)
}

fn oracle_combine(a u64, b u64) u64 {
	return oracle_mix(a ^ oracle_mix(b + u64(0x9e3779b97f4a7c15)))
}

fn call_event(f &Function, site &CallSite, values &[]u64, defined &[]bool, poison &[]bool, address u64) !EvalEvent {
	mut event := EvalEvent{ kind: .call, address: address, target: site.target, direct: site.target }
	if site.indirect >= 0 {
		if !defined[site.indirect] || poison[site.indirect] {
			return error('call target is undefined')
		}
		event.target = values[site.indirect]
	}
	fallback := argument_registers(f.abi)
	for index, arg in site.args {
		if !defined[arg] || poison[arg] { return error('call snapshot is undefined') }
		event.regs << if index < site.arg_regs.len {
			site.arg_regs[index]
		} else if index < fallback.len {
			fallback[index]
		} else {
			-1 - index
		}
		event.values << values[arg]
	}
	return event
}

fn unknown_event(f &Function, site &EffectSite, regs &[]u64, values &[]u64, defined &[]bool, poison &[]bool, reg_poison &[]bool, address u64) !EvalEvent {
	mut event := EvalEvent{ kind: .unknown, address: address, detail: site.name.clone() }
	for reg in site.reads {
		value := if f.form != .registers && reg < site.state.len { site.state[reg] } else { -1 }
		if value >= 0 {
			if !defined[value] || poison[value] {
				return error('unknown effect snapshot is undefined')
			}
			event.values << values[value]
		} else {
			if reg_poison[reg] { return error('unknown effect snapshot is undefined') }
			event.values << regs[reg]
		}
		event.regs << reg
	}
	return event
}

fn oracle_effect(event &EvalEvent, writes &[]int, clobbers &[]int, writes_memory bool, options EvalOptions, immutable &ConstMemory, initial_memory &map[u64]u8, mut trace EvalTrace, mut regs []u64, mut poison []bool, mut memory map[u64]u8) {
	mut hash := oracle_combine(options.seed, trace.effects)
	hash = oracle_combine(hash, event.target)
	for index, reg in event.regs {
		value := event.values[index]
		if event.kind == .call && reg >= 0 && value == clobber_value(options.seed, reg, register_bits(reg)) {
			continue
		}
		hash = oracle_combine(hash, value)
	}
	if options.scribble && writes_memory {
		for index, reg in event.regs {
			if reg < 0 || register_bits(reg) != 64 || options.scribble_skip[reg] { continue }
			address := event.values[index]
			if event.kind == .call && address == clobber_value(options.seed, reg, 64) { continue }
			// Immutable loader-final ranges cannot be scribbled by an effect.
			if _ := immutable.read_constant(address, 64) { continue }
			value := oracle_combine(hash, u64(reg))
			for j in 0 .. 8 {
				if _ := immutable.read_constant(address + u64(j), 8) { continue }
				memory[address + u64(j)] = u8(value >> (8 * j))
			}
		}
	}
	if options.restore_initial_memory {
		for address, byte in *initial_memory { memory[address] = byte }
	}
	for reg in *writes {
		regs[reg] = if reg in *clobbers {
			clobber_value(options.seed, reg, register_bits(reg))
		} else {
			oracle_combine(hash, u64(0x1000 + reg)) & width_mask(register_bits(reg))
		}
		poison[reg] = false
	}
	trace.effects++
	if trace.enabled { trace.events << event.clone() }
}

fn end_event(f &Function, block int, kind EvalEventKind, target u64, result u64, regs &[]u64, values &[]u64, defined &[]bool, poison &[]bool, reg_poison &[]bool) !EvalEvent {
	term := f.blocks[block].term
	mut event := EvalEvent{ kind: kind, address: term.address, target: target, direct: term.target_address, value: result }
	if kind == .tail_call && term.site >= 0 {
		snapshot := call_event(f, &f.calls[term.site], values, defined, poison, term.address)!
		event.regs = snapshot.regs.clone()
		event.values = snapshot.values.clone()
		if event.target == 0 { event.target = snapshot.target }
	}
	roots := if kind == .tail_call {
		tail_registers(f.abi)
	} else {
		[]int{len: register_count, init: index}
	}
	for reg in roots {
		if reg in event.regs { continue }
		if kind == .tail_call && term.site >= 0 && reg in call_input_registers(f.abi) {
			continue
		}
		value := if kind == .tail_call && f.form != .registers && reg < f.blocks[block].register_out.len {
			f.blocks[block].register_out[reg]
		} else {
			-1
		}
		if value >= 0 {
			if !defined[value] || poison[value] { return error('exit snapshot is undefined') }
			event.values << values[value]
		} else {
			if reg_poison[reg] { return error('exit snapshot is undefined') }
			event.values << regs[reg]
		}
		event.regs << reg
	}
	return event
}

fn error_event(message &string) EvalEvent {
	if *message == 'call does not return' { return EvalEvent{ kind: .no_return } }
	if message.contains('step limit') { return EvalEvent{ kind: .step_limit } }
	if message.contains('integer divide') || message.contains('integer quotient') {
		return EvalEvent{ kind: .trap, detail: 'integer divide error' }
	}
	if message.starts_with('explicit trap') || *message == 'cannot execute trap terminator' {
		return EvalEvent{ kind: .trap, detail: 'explicit trap' }
	}
	if *message == 'cannot execute invalid terminator' {
		return EvalEvent{ kind: .trap, detail: 'invalid instruction' }
	}
	if *message == 'cannot execute unreachable terminator' {
		return EvalEvent{ kind: .unreachable }
	}
	return EvalEvent{ kind: .malformed, detail: message.clone() }
}

// evaluate_trace retains all observations before a trap or execution limit. The
// oracle is opt-in, so ordinary evaluate calls keep their original error policy.
pub fn evaluate_trace(f &Function, registers &[]u64, memory &map[u64]u8, max_steps int, options EvalOptions, immutable &ConstMemory) !EvalTrace {
	verify(f)!
	mut trace := EvalTrace{ enabled: true }
	evaluate_recorded(f, registers, memory, max_steps, options, immutable, mut trace) or {
		message := err.msg()
		trace.failure = message.clone()
		trace.events << error_event(&message)
	}
	return trace
}
