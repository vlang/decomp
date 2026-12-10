// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Interface-stage driver, marking and call-result demand from fd-analysis.
module analysis

import ir

fn semantic_relevance(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, frame &FrameInfo, out &FunctionInterface, mut marks Relevance) {
	variadic, _, base := variadic_start(f, frame)
	for block in cfg.order {
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if variadic && saves_variadic_argument(f, frame, id, base) { continue }
			if i.op in [.load, .store, .trap_if, .udiv, .urem, .sdiv, .srem, .udiv_wide, .urem_wide,
				.sdiv_wide, .srem_wide] {
				marks.args(f, id, relevant_semantic)
			} else if i.op == .intrinsic && !f.instruction_is_pure(id) {
				marks.args(f, id, relevant_semantic)
			} else if i.op == .unknown {
				effect := &f.effects[int(i.imm)]
				for reg in effect.reads {
					marks.push(snapshot_value(&effect.state, reg), relevant_semantic, 64)
				}
			}
		}
		t := f.blocks[block].term
		if t.kind == .branch { marks.push(t.cond, relevant_semantic, 1) }
		if t.kind == .indirect_jump { marks.push(t.value, relevant_semantic, 64) }
	}
	for call in out.calls {
		callee := callee_view(ctx, call.address, call.target)
		if call.tail {
			marks.push(f.blocks[call.block].term.value, relevant_semantic, 64)
		} else {
			marks.push(f.calls[int(f.insts[call.call].imm)].indirect, relevant_semantic, 64)
		}
		for reg in call.proven_args.registers() {
			marks.push(call_snapshot(f, call.call, call.block, reg), relevant_semantic, callee_read_bits(f, ctx, callee, reg))
		}
	}
	marks.propagate(f, cfg, relevant_semantic)
}

fn direct_result_uses(f &ir.Function, cfg &ir.Cfg, out &FunctionInterface, marks &Relevance) []u8 {
	mut direct := []u8{len: f.insts.len}
	for block in cfg.order {
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if i.op in [.load, .store, .unknown, .trap_if] || (i.op == .intrinsic && !f.instruction_is_pure(id)) {
				for value in f.value_operands(id) { if value >= 0 { direct[value] = 1 } }
			}
		}
		t := f.blocks[block].term
		if t.kind == .branch { direct[t.cond] = 1 }
	}
	for call in out.calls {
		target := if call.tail {
			f.blocks[call.block].term.value
		} else {
			f.calls[int(f.insts[call.call].imm)].indirect
		}
		if target >= 0 { direct[target] = 1 }
		for reg in call.proven_args.registers() {
			value := call_snapshot(f, call.call, call.block, reg)
			if value >= 0 { direct[value] = 1 }
		}
	}
	for id, i in f.insts {
		if !f.instruction_is_pure(id) || i.op == .phi || direct[id] != 1 || !marks.marked(id, relevant_semantic) {
			continue
		}
		for value in f.value_operands(id) {
			if value >= 0 && direct[value] == 0 { direct[value] = 2 }
		}
	}
	return direct
}

fn present_call_results(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, marks &Relevance, mut out FunctionInterface) {
	direct := direct_result_uses(f, cfg, &out, marks)
	candidate_reg := if out.result.has_candidate { out.result.candidate.reg } else { -1 }
	candidate := returned_marks(f, cfg, candidate_reg)
	for index in 0 .. out.calls.len {
		call := out.calls[index]
		if call.tail {
			out.calls[index].forwards_result = true
			out.calls[index].result_use = [ResultUse.forwarded, .forwarded]!
			continue
		}
		callee := callee_view(ctx, call.address, call.target)
		mut candidates := [ir.result_register(f.abi), ir.vector_result_register(f.abi)]
		if callee.kind != .unknown && !callee.opaque {
			candidates.clear()
			if callee.contract.result.kind == .value { candidates << callee.contract.result.reg }
		}
		mut count := 0
		for id, i in f.insts {
			if i.op == .nop || projection_call(f, id) != call.call { continue }
			reg := projection_register(f, id)
			semantic := marks.marked(id, relevant_semantic) || marks.marked(id, relevant_likely)
			returned := marks.marked(id, relevant_result) || (reg == candidate_reg && candidate[id])
			if semantic {
				out.calls[index].semantic.insert(reg)
				if !marks.marked(id, relevant_semantic) || direct[id] == 0 {
					out.calls[index].likely_use.insert(reg)
				}
			} else if returned {
				out.calls[index].forwards_result = true
			}
			if reg in [ir.result_register(f.abi), ir.vector_result_register(f.abi)] {
				level := if semantic && marks.marked(id, relevant_semantic) && direct[id] != 0 {
					ResultUse.semantic
				} else if semantic {
					ResultUse.likely
				} else if returned {
					ResultUse.forwarded
				} else {
					ResultUse.none_
				}
				position := if reg == ir.result_register(f.abi) { 0 } else { 1 }
				if int(level) > int(out.calls[index].result_use[position]) {
					out.calls[index].result_use[position] = level
				}
			}
			if (semantic || returned) && reg in candidates && count < 2 && reg !in out.calls[index].results {
				out.calls[index].results[count] = reg
				count++
			}
		}
		if candidates.len > 0 && out.calls[index].results[1] == candidates[0] {
			a := out.calls[index].results[0]
			out.calls[index].results[0] = candidates[0]
			out.calls[index].results[1] = a
		}
	}
}

fn parameter_computation(f &ir.Function, value int, params RegisterSet) bool {
	mut pending := [value]
	mut steps := 0
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		steps++
		if id < 0 || steps > 32 || pending.len > 16 { return false }
		i := f.insts[id]
		if i.op == .entry_reg {
			if i.reg != ir.stack_register(f.abi) && !params.contains(i.reg) { return false }
		} else if i.op in [.constant, .load] || projection_call(f, id) >= 0 {
			continue
		} else if f.instruction_is_pure(id) && i.op != .phi {
			pending << f.value_operands(id)
		} else {
			return false
		}
	}
	return true
}

fn reconcile_call_lists(f &ir.Function, frame &FrameInfo, mut out FunctionInterface) {
	mut params := RegisterSet{}
	for p in out.params { if p.loc.kind == .register { params.insert(p.loc.reg) } }
	for index in 0 .. out.args.len {
		if out.args[index].unread && out.args[index].loc.kind == .register && out.args[index].value >= 0 && !parameter_computation(f, out.args[index].value, params) {
			out.args[index].value = -1
		}
	}
	for index in 0 .. out.calls.len {
		call := out.calls[index]
		if call.target != f.address { continue }
		start := out.args.len
		for p in out.params {
			if p.loc.kind == .register {
				out.args << Argument{
					loc:         p.loc
					value:       call_snapshot(f, call.call, call.block, p.loc.reg)
					name:        p.name.clone()
					likely_bits: if p.class == .int_ && p.used && p.bits <= 16 {
						p.bits
					} else {
						0
					}
				}
			} else {
				out.args << stack_argument(frame, call.call, call.block, p.loc.offset, &p.name, f.abi)
			}
		}
		out.calls[index].args_start = start
		out.calls[index].shown_start = start
		out.calls[index].args_len = out.params.len
		out.calls[index].shown_len = out.params.len
		out.calls[index].presented = false
		out.calls[index].evidence = out.params_evidence
		out.calls[index].variadic_from = if out.variadic { out.params.len } else { -1 }
	}
	tail_calls_pass_parameters(f, mut out)
}

fn tail_own_parameter(f &ir.Function, iface &FunctionInterface, block int, reg int) bool {
	mut own := false
	for param in iface.params {
		if param.loc.kind == .register && param.loc.reg == reg {
			own = true
			break
		}
	}
	value := resolved(f, call_snapshot(f, -1, block, reg))
	return own && value >= 0 && f.insts[value].op == .entry_reg && f.insts[value].reg == reg
}

fn tail_calls_pass_parameters(f &ir.Function, mut out FunctionInterface) {
	ints := ir.argument_registers(f.abi)
	for index in 0 .. out.calls.len {
		call := out.calls[index]
		if !call.tail || !call.guessed || call.presented || call.variadic_from >= 0 { continue }
		mut position_regs := ints.clone()
		mut top := -1
		for pos, reg in ints {
			vector := ir.vector_register(f.abi, pos)
			if f.abi == .win64 && !tail_own_parameter(f, &out, call.block, reg) && tail_own_parameter(f, &out, call.block, vector) {
				position_regs[pos] = vector
			}
			if tail_own_parameter(f, &out, call.block, position_regs[pos]) { top = pos }
		}
		if top < 0 { continue }
		mut listed := 0
		for at in call.args_start .. call.args_start + call.args_len {
			arg := &out.args[at]
			if arg.loc.kind != .register || (f.abi != .win64 && arg.loc.reg !in ints) { break }
			listed++
		}
		if listed > top { continue }
		mut args := []Argument{}
		for at in call.args_start .. call.args_start + listed { args << out.args[at].clone() }
		for pos in listed .. top + 1 {
			reg := position_regs[pos]
			value := call_snapshot(f, -1, call.block, reg)
			args << Argument{
				loc:   Location{ reg: reg }
				value: if is_clobber(f, value, reg) {
					-1
				} else {
					value
				}
			}
		}
		for at in call.args_start + listed .. call.args_start + call.args_len {
			args << out.args[at].clone()
		}
		new_start := out.args.len
		new_len := args.len
		out.args << args
		same := call.shown_start == call.args_start && call.shown_len == call.args_len
		out.calls[index].args_start = new_start
		out.calls[index].args_len = new_len
		if same {
			out.calls[index].shown_start = new_start
			out.calls[index].shown_len = new_len
		}
	}
}

fn value_addresses(f &ir.Function) []u64 {
	mut addresses := []u64{}
	for id, i in f.insts {
		if i.op in [.nop, .set_reg] { continue }
		for pos, value in f.value_operands(id) {
			if i.op == .load || (i.op == .store && pos == 0) { continue }
			if i.op == .call && f.calls[int(i.imm)].indirect == value { continue }
			if value >= 0 && f.insts[value].bits == 64 {
				if c := constant(f, value) {
					if c != 0 && c !in addresses { addresses << c }
				}
			}
		}
	}
	for block in f.blocks {
		if block.term.kind == .ret && block.term.value >= 0 {
			if c := constant(f, block.term.value) {
				if c != 0 && c !in addresses { addresses << c }
			}
		}
	}
	addresses.sort()
	return addresses
}

// analyze_interface publishes sound contracts separately from likely argument,
// parameter and result presentation. Only proven variadic/exit narrowing changes
// snapshots; likely facts remain metadata for the emitter's checked view.
pub fn analyze_interface(mut f ir.Function, frame &FrameInfo, ctx &InterfaceContext) !InterfaceFacts {
	if ctx.has_own && ctx.own.asserted { validate_asserted_prototype(&ctx.own, f.abi)! }
	ir.build_ssa(mut f)!
	cfg := ir.control_flow(&f)
	mut facts := InterfaceFacts{}
	facts.stats.variadic_operands_removed = narrow_variadic_calls(mut f, &cfg, ctx)
	exits := classify_contract_exits(&f, &cfg, ctx, frame)
	mut sound := relevance_for(&f)
	reads, widths := sound_relevance(&f, &cfg, ctx, frame, &exits, mut sound)
	mut bytes := i64(0)
	first := ir.stack_argument_offset(f.abi)
	for input in frame.inputs {
		if input.offset >= first && input.offset + input.size - first > bytes {
			bytes = input.offset + input.size - first
		}
	}
	facts.contract = FunctionContract{
		abi:         f.abi
		has_abi:     true
		known:       true
		reads:       reads
		writes:      exits.writes
		clobbers:    exits.clobbers
		noreturn:    ctx.noreturn
		balanced:    frame.balanced
		stack_bytes: u32(if bytes > i64(0xffffffff) {
			i64(0xffffffff)
		} else {
			bytes
		})
		read_widths: widths
		asserted:    f.calls.any(it.asserted)
	}
	for id, inst in f.insts {
		if inst.op != .entry_reg || !reads.contains(inst.reg) || argument_slot(f.abi, inst.reg) >= 0 || sound.masks[id] == 0 {
			continue
		}
		mut bits := 8
		for width in [8, 16, 32] {
			if sound.masks[id] & ~ir.width_mask(width) != 0 { bits = width * 2 }
		}
		facts.contract.storage_widths[inst.reg] = u8(bits)
	}
	if ctx.has_own && ctx.own.asserted {
		facts.contract.asserted = true
		facts.interface.notes << 'analyst assertion: ${ctx.own.provenance}; function storage and calling convention'
		// Keep additional observed machine dependencies. Explicit widths constrain
		// declared inputs and are independently checked against the actual body.
		facts.contract.reads = facts.contract.reads.union(ctx.own.reads)
		for param in ctx.own.params {
			if param.loc.kind == .register {
				facts.contract.storage_widths[param.loc.reg] = u8(param.bits)
			}
		}
	}
	untouched := untouched_entries(&f, &cfg)
	uses := call_use_counts(&f)
	mut forwarded := RegisterSet{}
	mut positioned := RegisterSet{}
	for block in cfg.order {
		mut available := untouched[block]
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if i.op == .call {
				add_call_arguments(&f, &cfg, ctx, frame, id, block, available, &uses, mut facts.interface, mut forwarded, mut positioned)
			}
			if i.op in [.call, .unknown] {
				for reg in 0 .. ir.register_count {
					if effect_writes(&f, i, reg) { available.remove(reg) }
				}
			}
		}
		if f.blocks[block].term.kind == .tail_call {
			add_call_arguments(&f, &cfg, ctx, frame, -1, block, available, &uses, mut facts.interface, mut forwarded, mut positioned)
		}
	}
	facts.contract.asserted = facts.contract.asserted || facts.interface.calls.any(it.asserted)
	mut marks := relevance_for(&f)
	semantic_relevance(&f, &cfg, ctx, frame, &facts.interface, mut marks)
	mut entry_bits := []u64{len: 16}
	record_entry_bits(&f, &marks, mut entry_bits)
	for call in facts.interface.calls {
		for reg in call.likely_args.registers() {
			marks.push(call_snapshot(&f, call.call, call.block, reg), relevant_likely, 64)
		}
	}
	marks.propagate(&f, &cfg, relevant_likely)
	record_entry_bits(&f, &marks, mut entry_bits)
	decide_result(&f, &cfg, ctx, frame, &exits, &marks, mut facts.interface)
	if facts.interface.result.shape.kind == .value {
		for value in returning_values(&f, &cfg, facts.interface.result.shape.reg) {
			marks.push(value, relevant_result, facts.interface.result.shape.bits)
		}
	}
	for reg in f.observed_returns {
		for value in returning_values(&f, &cfg, reg) {
			marks.push(value, relevant_result, 64)
		}
	}
	marks.propagate(&f, &cfg, relevant_result)
	record_entry_bits(&f, &marks, mut entry_bits)
	present_call_results(&f, &cfg, ctx, &marks, mut facts.interface)
	presented_parameters(&f, &cfg, ctx, frame, &marks, &entry_bits, forwarded, positioned, reads, mut facts.interface)
	reconcile_call_lists(&f, frame, mut facts.interface)
	facts.contract.params = parameter_shape(&f, frame, &facts.interface)
	if ctx.has_own && ctx.own.asserted {
		facts.contract.params.stack_exact = true
		facts.contract.params.stack_slots = 0
		for param in ctx.own.params {
			if param.loc.kind != .stack { continue }
			slot := int(facts.contract.params.stack_slots)
			facts.contract.params.stack_offsets[slot] = param.loc.offset
			facts.contract.params.stack_bits[slot] = u16(param.bits)
			facts.contract.params.stack_slots++
		}
	}
	facts.contract.result = if facts.interface.result.has_candidate {
		facts.interface.result.candidate
	} else {
		facts.interface.result.shape
	}
	facts.interface.addresses = value_addresses(&f)
	if ctx.verify {
		check_contract(&f, ctx, frame, &facts.contract) or { facts.interface.check = err.msg() }
	}
	for call in facts.interface.calls {
		facts.stats.calls++
		match call.callee {
			.unknown { facts.stats.calls_unknown++ }
			.summary { facts.stats.calls_summary++ }
			.prototype { facts.stats.calls_proto++ }
		}
		if call.callee != .unknown && call.evidence == .proven { facts.stats.calls_proven++ }
	}
	for block in cfg.order {
		t := f.blocks[block].term
		if t.kind == .ret {
			for reg, value in f.blocks[block].register_out {
				if value >= 0 && reg != ir.stack_register(f.abi) && reg !in f.observed_returns
					&& !facts.contract.writes.contains(reg) {
					f.blocks[block].register_out[reg] = -1
					facts.stats.return_operands_removed++
				}
			}
		} else if t.kind == .tail_call {
			callee := callee_view(ctx, t.address, t.target_address)
			if callee.kind != .summary || callee.opaque { continue }
			gone := callee.contract.writes.union(callee.contract.clobbers).union(callee.contract.params.registers(callee.contract.effective_abi(f.abi))).difference(callee.contract.reads)
			for reg, value in f.blocks[block].register_out {
				if value >= 0 && reg != ir.stack_register(f.abi) && gone.contains(reg) {
					f.blocks[block].register_out[reg] = -1
					facts.stats.tail_operands_removed++
				}
			}
		}
	}
	facts.stats.changed = facts.stats.return_operands_removed + facts.stats.tail_operands_removed + facts.stats.variadic_operands_removed > 0
	ir.verify(&f)!
	return facts
}
