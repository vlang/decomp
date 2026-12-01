// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Frame-aware interpreter/oracle translated from fd-analysis/src/check.rs.
module analysis

import ir

const frame_stack_base = u64(0x7ffd00000008)
const frame_tls_base = u64(0x7f3c00000000)
const frame_window = u64(1) << 26

pub struct FrameCheckOptions implements IClone {
pub:
	runs                int = 16
	seed                u64 = 0x5eed
	step_limit          int = 10000
	object_bytes        int = 32
	escape_rule         EscapeRule
	canary_sources      []CanarySource
	canary_checks       []u64
	independent_answers bool
}

pub struct FrameCheckStats implements IClone {
pub mut:
	runs             int
	events           int
	step_limited     int
	uninit_runs      int
	unsupported_runs int
	diagnostic       string
}

struct FrameEvent {
	kind    int // 0 store; 1 call; 2 return; 3 tail; 4 trap; 5 unresolved
	address u64
	target  u64
	value   u64
	bits    int
}

struct FrameExecution implements IClone {
mut:
	registers     []u64
	poison        []bool
	memory        map[u64]u8
	events        []FrameEvent
	stores        []ir.StoreEvent
	observations  []u64
	uninitialized bool
	guard_fired   bool
	limited       bool
}

fn check_mix(value u64) u64 {
	mut x := value
	x = (x ^ (x >> 30)) * u64(0xbf58476d1ce4e5b9)
	x = (x ^ (x >> 27)) * u64(0x94d049bb133111eb)
	return x ^ (x >> 31)
}

fn check_load(memory &map[u64]u8, address u64, bits int, seed u64) u64 {
	mut value := u64(0)
	for byte in 0 .. (bits + 7) / 8 {
		at := address + u64(byte)
		b := if at in *memory { (*memory)[at] } else { u8(check_mix(seed ^ at)) }
		value |= u64(b) << (8 * byte)
	}
	return value & ir.width_mask(bits)
}

fn check_store(mut memory map[u64]u8, address u64, value u64, bits int) {
	for byte in 0 .. (bits + 7) / 8 { memory[address + u64(byte)] = u8(value >> (8 * byte)) }
}

// frame_run_state separates ordinary inputs from the frame/TLS window (P6).
pub fn frame_run_state(seed u64) []u64 {
	mut regs := []u64{len: ir.register_count}
	for reg in 0 .. regs.len {
		v := check_mix(seed ^ u64(reg + 1))
		bucket := (seed + u64(reg)) % 8
		regs[reg] = match bucket {
			0 { u64(0) }
			1 { u64(1) }
			2 { ~u64(0) }
			3 { u64(0x80000000) }
			else { v }
		}
		if regs[reg] - (frame_stack_base - frame_window) < 2 * frame_window || regs[reg] - (frame_tls_base - frame_window) < 2 * frame_window {
			regs[reg] ^= u64(1) << 44
		}
		regs[reg] &= ir.width_mask(ir.register_bits(reg))
	}
	regs[4] = frame_stack_base + (seed % 4096) * 16
	return regs
}

fn protected_bytes(abi ir.Abi, frame &FrameInfo, regs &[]u64, options &FrameCheckOptions, seed u64) map[u64]u8 {
	mut private := map[u64]u8{}
	entry := (*regs)[ir.stack_register(abi)]
	for slot in frame.slots {
		if slot.base == 0 && slot.kind == .saved && slot.saved_register >= 0 {
			check_store(mut private, entry + u64(slot.offset), (*regs)[slot.saved_register], slot.size * 8)
		}
	}
	if frame.canary.found {
		source := frame.canary.source
		mut at := if source.kind == .tls { frame_tls_base + source.address } else { source.address }
		if source.kind == .indirect { at = check_load(&private, at, 64, seed) }
		guard := check_load(&private, at, 64, seed)
		mask := if frame.canary.has_mask { entry + u64(frame.canary.mask) } else { u64(0) }
		check_store(mut private, entry + u64(frame.canary.offset), guard ^ mask, 64)
	}
	// Source bytes are protected separately from saved frame bytes, not preseeded
	// as stack locations. Reading them uses the deterministic memory model.
	_ = options
	return private
}

fn source_protected(options &FrameCheckOptions, address u64) bool {
	for source in options.canary_sources {
		at := if source.kind == .tls { frame_tls_base + source.address } else { source.address }
		if address - at < 8 { return true }
	}
	return false
}

fn oracle_range(mut run FrameExecution, private &map[u64]u8, options &FrameCheckOptions, start u64, count int, seed u64, salt u64, observe bool, scribble bool) {
	if count <= 0 || count > 4096 { return }
	mut hash := check_mix(start)
	for byte in 0 .. count {
		at := start + u64(byte)
		if at in *private || source_protected(options, at) { continue }
		if observe {
			hash = check_mix(hash ^ check_load(&run.memory, at, 8, seed) ^ ((at << 17) | (at >> 47)))
		}
		if scribble { run.memory[at] = u8(check_mix(salt ^ at)) }
	}
	if observe { run.observations << hash }
}

fn oracle_call(f &ir.Function, frame &FrameInfo, options &FrameCheckOptions, private &map[u64]u8, values &[]u64, defined &[]bool, poison &[]bool, id int, block int, tail bool, entry u64, seed u64, scribble bool, mut run FrameExecution) !u64 {
	mut address := f.blocks[block].term.address
	mut target := f.blocks[block].term.target_address
	mut regs := []int{}
	mut operands := []int{}
	mut state := []int{}
	mut writes := ir.caller_saved_registers(f.abi)
	mut call_abi := f.abi
	mut stack_params := []ir.StackParameter{}
	if !tail {
		i := f.insts[id]
		address = i.address
		site := &f.calls[int(i.imm)]
		target = site.target
		regs = site.arg_regs.clone()
		operands = site.args.clone()
		state = site.state.clone()
		writes = site.written_registers(f.abi)
		call_abi = site.effective_abi(f.abi)
		stack_params = site.stack_params.clone()
		if site.indirect >= 0 { target = checked_value(values, defined, poison, site.indirect)! }
	} else {
		state = f.blocks[block].register_out.clone()
		term := f.blocks[block].term
		mut read_regs := ir.call_input_registers(f.abi)
		if term.site >= 0 && term.site < f.calls.len {
			read_regs = f.calls[term.site].arg_regs.clone()
			writes = f.calls[term.site].written_registers(f.abi)
			call_abi = f.calls[term.site].effective_abi(f.abi)
			stack_params = f.calls[term.site].stack_params.clone()
		}
		for reg in read_regs {
			value := snapshot_value(&state, reg)
			if value >= 0 {
				regs << reg
				operands << value
			}
		}
		if f.blocks[block].term.value >= 0 {
			target = checked_value(values, defined, poison, f.blocks[block].term.value)!
		}
	}
	if target in options.canary_checks {
		run.guard_fired = run.guard_fired || f.blocks[block].term.kind in [.trap, .unreachable]
		return u64(0)
	}
	index := run.events.len
	mut hash := check_mix(seed ^ target ^ u64(index))
	mut passed := []u64{}
	for pos, value in operands {
		v := checked_value(values, defined, poison, value)!
		passed << v
		if !options.independent_answers { hash = check_mix(hash ^ v ^ u64(regs[pos] + 1)) }
	}
	if options.independent_answers { hash = check_mix(seed ^ check_mix(u64(index) ^ u64(0x5eed))) }
	mut sp := run.registers[ir.stack_register(f.abi)]
	if snapshot_value(&state, ir.stack_register(f.abi)) >= 0 {
		sp = checked_value(values, defined, poison, state[ir.stack_register(f.abi)])!
	}
	mut area_known := false
	mut area_end := i64(0)
	if !tail {
		for site in frame.calls {
			// Instruction ids survive the frame stage; addresses disambiguate clones.
			if site.inst == id || (address != 0 && site.inst >= 0 && site.inst < f.insts.len && f.insts[site.inst].address == address) {
				area_known = true
				area_end = site.area_end
				break
			}
		}
	}
	shadow := int(shadow_bytes(call_abi))
	for param in stack_params {
		offset := param.offset - if tail { i64(0) } else { ir.return_address_size(call_abi) }
		oracle_range(mut run, private, options, sp + u64(offset), param.bits / 8, seed, hash, true, scribble)
	}
	if area_known {
		start := sp + u64(shadow)
		count := i64(entry + u64(area_end) - start)
		if count > 0 && count <= 4096 {
			oracle_range(mut run, private, options, start, int(count), seed, hash, true, scribble)
		}
	}
	if scribble { oracle_range(mut run, private, options, sp, shadow, seed, hash ^ 1, false, true) }
	if scribble && !options.independent_answers {
		for pos, v in passed {
			if regs[pos] == ir.stack_register(f.abi) { continue }
			size := if options.object_bytes > 0 && options.object_bytes <= 2048 {
				options.object_bytes
			} else {
				0
			}
			start := if options.escape_rule == .whole_frame { v - u64(size) } else { v }
			count := if options.escape_rule == .whole_frame { size * 2 } else { size }
			oracle_range(mut run, private, options, start, count, seed, hash ^ u64(pos + 2), true, true)
		}
	}
	run.events << FrameEvent{ kind: if tail { 3 } else { 1 }, address: address, target: target, value: hash }
	for reg in writes {
		if reg >= 0 && reg < run.registers.len {
			run.registers[reg] = check_mix(hash ^ u64(reg + 1)) & ir.width_mask(ir.register_bits(reg))
			run.poison[reg] = false
		}
	}
	return check_mix(hash ^ 1)
}

fn checked_value(values &[]u64, defined &[]bool, poison &[]bool, value int) !u64 {
	if value < 0 || value >= values.len || !(*defined)[value] {
		return error('value ${value} is unavailable in frame interpreter')
	}
	if (*poison)[value] { return error('undefined value reaches an observable frame effect') }
	return (*values)[value]
}

fn execute_frame(f &ir.Function, frame &FrameInfo, options &FrameCheckOptions, regs &[]u64, private &map[u64]u8, seed u64, scribble bool) !FrameExecution {
	mut run := FrameExecution{ registers: (*regs).clone(), poison: []bool{len: ir.register_count}, memory: (*private).clone() }
	mut values := []u64{len: f.insts.len}
	mut defined := []bool{len: f.insts.len}
	mut poison := []bool{len: f.insts.len}
	mut locals := []u64{len: f.local_bits.len}
	mut local_poison := []bool{len: f.local_bits.len}
	mut local_defined := []bool{len: f.local_bits.len}
	mut block := f.entry
	mut pred := -1
	mut steps := 0
	for steps < options.step_limit {
		mut phi_ids := []int{}
		mut phi_values := []u64{}
		mut phi_poison := []bool{}
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if i.op != .phi { continue }
			mut incoming := -1
			for input in f.phis[int(i.imm)].inputs {
				if input.pred == pred {
					incoming = input.value
					break
				}
			}
			if incoming < 0 || !defined[incoming] { return error('missing frame phi edge') }
			phi_ids << id
			phi_values << values[incoming]
			phi_poison << poison[incoming]
		}
		for pos, id in phi_ids {
			values[id] = phi_values[pos]
			poison[id] = phi_poison[pos]
			defined[id] = true
		}
		for id in f.blocks[block].instructions {
			steps++
			if steps >= options.step_limit {
				run.limited = true
				return run
			}
			i := f.insts[id]
			if i.op in [.nop, .phi] { continue }
			mut a := u64(0)
			mut b := u64(0)
			mut c := u64(0)
			mut tainted := false
			for n in 0 .. i.op.arity() {
				v := i.operand(n)
				if v < 0 || !defined[v] { return error('unavailable scalar input at ${id}') }
				if n == 0 {
					a = values[v]
				} else if n == 1 {
					b = values[v]
				} else {
					c = values[v]
				}
				if poison[v] { tainted = true }
			}
			mut result := u64(0)
			match i.op {
				.constant { result = i.imm }
				.entry_reg { result = (*regs)[i.reg] }
				.get_reg {
					result = run.registers[i.reg]
					tainted = run.poison[i.reg]
				}
				.set_reg {
					run.registers[i.reg] = a
					run.poison[i.reg] = tainted
				}
				.undef {
					result = check_mix(seed ^ i.address ^ u64(i.reg + 1))
					run.uninitialized = run.uninitialized || i.undef_kind == .uninitialized
					tainted = i.undef_kind != .clobber
				}
				.copy_in {
					if !local_defined[int(i.imm)] { return error('uninitialized unthreaded local') }
					result = locals[int(i.imm)]
					tainted = local_poison[int(i.imm)]
				}
				.copy_out {
					locals[int(i.imm)] = a
					local_poison[int(i.imm)] = tainted
					local_defined[int(i.imm)] = true
				}
				.load {
					if tainted { return error('undefined load address') }
					result = check_load(&run.memory, a, i.bits, seed)
				}
				.store {
					if tainted { return error('undefined store') }
					check_store(mut run.memory, a, b, i.bits)
					run.stores << ir.StoreEvent{a, b, i.bits}
					if a - ((*regs)[ir.stack_register(f.abi)] - frame_window) >= 2 * frame_window {
						run.events << FrameEvent{ kind: 0, address: a, value: b, bits: i.bits }
					}
				}
				.call {
					result = oracle_call(f, frame, options, private, &values, &defined, &poison, id, block, false, (*regs)[ir.stack_register(f.abi)], seed, scribble, mut run)!
				}
				.unknown { return error('unknown effects are outside the frame oracle') }
				.trap_if {
					if tainted { return error('undefined trap condition') }
					if a != 0 {
						run.events << FrameEvent{ kind: 4, address: i.address }
						return run
					}
				}
				.select {
					tainted = poison[i.a] || if a & 1 != 0 { poison[i.b] } else { poison[i.c] }
					result = if a & 1 != 0 { b } else { c }
				}
				else {
					abits := if i.a >= 0 { f.insts[i.a].bits } else { i.bits }
					bbits := if i.b >= 0 { f.insts[i.b].bits } else { i.bits }
					result = ir.eval_scalar(i.op, i.bits, a, b, c, abits, bbits, i.imm)!
				}
			}
			if i.op.has_value() {
				values[id] = result & ir.width_mask(i.bits)
				poison[id] = tainted
				defined[id] = true
			}
		}
		t := f.blocks[block].term
		match t.kind {
			.jump {
				pred = block
				block = t.target
			}
			.branch {
				condition := checked_value(&values, &defined, &poison, t.cond)!
				pred = block
				block = if condition & 1 != 0 { t.target } else { t.other }
			}
			.ret {
				value := if t.value >= 0 {
					checked_value(&values, &defined, &poison, t.value)!
				} else {
					u64(0)
				}
				run.events << FrameEvent{ kind: 2, address: t.address, value: value }
				return run
			}
			.tail_call {
				oracle_call(f, frame, options, private, &values, &defined, &poison, -1, block, true, (*regs)[ir.stack_register(f.abi)], seed, scribble, mut run)!
				return run
			}
			.trap, .unreachable {
				run.events << FrameEvent{ kind: 4, address: t.address }
				return run
			}
			else { return error('unresolved transfer is outside the frame oracle') }
		}
	}
	run.limited = true
	return run
}

// check_frame compares the original and transformed function using callees that
// observe/scribble argument areas and escaped objects. An unsupported run is a
// counted skip; it never becomes a successful verification.
pub fn check_frame(before &ir.Function, after &ir.Function, frame &FrameInfo, options &FrameCheckOptions) !FrameCheckStats {
	ir.verify(before)!
	ir.verify(after)!
	mut stats := FrameCheckStats{}
	mut seed := options.seed
	for index in 0 .. options.runs {
		if index > 0 { seed = check_mix(seed + u64(index)) }
		mut regs := frame_run_state(seed)
		regs[ir.stack_register(before.abi)] = frame_stack_base + (seed % 4096) * 16
		for source in options.canary_sources {
			if source.kind == .tls && source.base_register >= 0 {
				regs[source.base_register] = frame_tls_base
			}
		}
		private := protected_bytes(before.abi, frame, &regs, options, seed)
		scribble := index % 2 == 1 && !options.independent_answers
		left := execute_frame(before, frame, options, &regs, &private, seed, scribble) or {
			stats.unsupported_runs++
			stats.diagnostic = err.msg()
			continue
		}
		right := execute_frame(after, frame, options, &regs, &private, seed, scribble) or {
			stats.unsupported_runs++
			stats.diagnostic = err.msg()
			continue
		}
		mut stray := false
		for store in left.stores {
			for byte in 0 .. (store.bits + 7) / 8 {
				at := store.address + u64(byte)
				if at in private && private[at] != u8(store.value >> (byte * 8)) { stray = true }
			}
		}
		if right.uninitialized || left.guard_fired || stray {
			stats.uninit_runs++
			continue
		}
		limited := left.limited || right.limited
		events := if limited {
			if left.events.len < right.events.len { left.events.len } else { right.events.len }
		} else {
			left.events.len
		}
		if !limited && left.events.len != right.events.len {
			return error('frame run ${index} seed 0x${seed:x}: event count ${left.events.len} != ${right.events.len}')
		}
		for event in 0 .. events {
			if left.events[event] != right.events[event] {
				return error('frame run ${index} seed 0x${seed:x}: event ${event} differs (${left.events[event]} / ${right.events[event]})')
			}
		}
		logs := if limited {
			if left.observations.len < right.observations.len {
				left.observations.len
			} else {
				right.observations.len
			}
		} else {
			left.observations.len
		}
		if !limited && left.observations.len != right.observations.len {
			return error('frame run ${index}: callee observation count differs')
		}
		for observation in 0 .. logs {
			if left.observations[observation] != right.observations[observation] {
				return error('frame run ${index} seed 0x${seed:x}: callee observation ${observation} differs')
			}
		}
		if !limited {
			mut visible := callee_saved(before.abi)
			for reg in ir.result_registers(before.abi) { visible.insert(reg) }
			visible.insert(ir.stack_register(before.abi))
			for reg in visible.registers() {
				if !left.poison[reg] && !right.poison[reg] && left.registers[reg] != right.registers[reg] {
					return error('frame run ${index} seed 0x${seed:x}: exit ${ir.register_name(reg)} differs')
				}
			}
		}
		stats.runs++
		stats.events += events
		if limited { stats.step_limited++ }
	}
	return stats
}
