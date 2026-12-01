// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-emit/check.rs: likely presentation facts cannot hide computation chains.
module ir

pub struct LikelyCheck {
pub mut:
	calls  []int
	result bool
	hidden []int
}

fn likely_copy(op Op) bool {
	return op in [.copy, .zext, .sext, .trunc, .extract, .insert, .concat, .phi, .copy_in]
}

fn likely_inputs(f &Function, value int) []int {
	if value < 0 || value >= f.insts.len { return []int{} }
	inst := f.insts[value]
	if inst.op == .copy_in {
		mut result := []int{}
		for copy in f.insts { if copy.op == .copy_out && copy.imm == inst.imm { result << copy.a } }
		return result
	}
	return f.value_operands(value)
}

fn likely_frame_address(f &Function, value int) bool {
	mut at := value
	for _ in 0 .. 32 {
		if at < 0 || at >= f.insts.len { return false }
		inst := f.insts[at]
		if inst.op in [.entry_reg, .get_reg] { return inst.reg == stack_register(f.abi) }
		if inst.op in [.copy, .zext] {
			at = inst.a
			continue
		}
		if inst.op in [.add, .sub] && f.insts[inst.b].op == .constant {
			at = inst.a
			continue
		}
		if inst.op == .add && f.insts[inst.a].op == .constant {
			at = inst.b
			continue
		}
		return false
	}
	return false
}

fn proven_call(f &Function, key int, shown &PresentedCall) PresentedCall {
	site_id := if key >= 0 && key < f.insts.len && f.insts[key].op == .call {
		int(f.insts[key].imm)
	} else if key < 0 && -1 - key < f.blocks.len {
		f.blocks[-1 - key].term.site
	} else {
		-1
	}
	if site_id < 0 || site_id >= f.calls.len { return shown.clone() }
	site := &f.calls[site_id]
	mut args := []PresentedArgument{}
	if shown.likely || shown.open {
		ints := argument_registers(f.abi)
		vectors := []int{len: vector_argument_count(f.abi), init: vector_register(f.abi, index)}
		for index, value in site.args {
			if index >= site.arg_regs.len { continue }
			reg := site.arg_regs[index]
			if reg !in ints && reg !in vectors { continue }
			mut unread := false
			mut narrow := 0
			mut same_shown := false
			mut other_shown := false
			for arg in shown.args {
				if arg.reg == reg {
					unread = arg.unread
					same_shown = true
					if !arg.likely_width { narrow = arg.bits }
				}
				if f.abi == .win64 && arg.reg >= 0 && ((reg in ints && arg.reg in vectors && ints.index(reg) == vectors.index(arg.reg)) || (reg in vectors && arg.reg in ints && vectors.index(reg) == ints.index(arg.reg))) {
					other_shown = true
				}
			}
			if unread || (!same_shown && other_shown) { continue }
			bits := if narrow > 0 { narrow } else { f.insts[value].bits }
			args << PresentedArgument{ reg: reg, value: value, bits: bits, typ: TypeHint{ bits: bits } }
		}
		// Explicit proven stack arguments are not speculative register choices.
		for arg in shown.args { if arg.reg < 0 && !arg.likely_width { args << arg.clone() } }
	} else {
		for arg in shown.args {
			if !arg.likely_width {
				args << arg.clone()
				continue
			}
			mut value := arg.value
			if arg.reg >= 0 && arg.reg < site.state.len && site.state[arg.reg] >= 0 {
				value = site.state[arg.reg]
			}
			bits := if value >= 0 && value < f.insts.len { f.insts[value].bits } else { 64 }
			args << PresentedArgument{ ...arg, value: value, bits: bits, typ: TypeHint{ bits: bits }, likely_width: false }
		}
	}
	return PresentedCall{ ...shown, args: args, likely: false, open: false }
}

fn proven_presentation(f &Function, shown &Presentation) Presentation {
	mut result := shown.clone()
	fill_proven_presentation(f, shown, mut result)
	return result
}

fn fill_proven_presentation(f &Function, shown &Presentation, mut result Presentation) {
	for key, call in shown.calls {
		if call.likely || call.open || call.args.any(it.likely_width) {
			result.calls[key] = proven_call(f, key, &call)
			result.vcalls.delete(key)
		}
	}
	if shown.result_likely {
		result.result = TypeHint{ bits: 64 }
		result.result_reg = result_register(f.abi)
		result.result_regs = [result_register(f.abi), vector_result_register(f.abi)]
		result.result_likely = false
	}
}

fn hidden_computation(f &Function, shown &Presentation, proven &Presentation) []bool {
	with_facts := presentation_needed(f, shown)
	without := presentation_needed(f, proven)
	mut hidden := []bool{len: f.insts.len}
	for id, inst in f.insts {
		hidden[id] = without[id] && !with_facts[id] && (inst.op.is_pure() || inst.op == .load) && !likely_copy(inst.op) && inst.op !in [
			.constant,
			.undef,
			.entry_reg,
			.get_reg,
			.intrinsic_result,
		] && !likely_frame_address(f, id)
	}
	// P7 permits unused loads and the address calculation used only for them.
	mut work := []int{}
	for id, inst in f.insts { if hidden[id] && inst.op == .load { work << id } }
	mut seen := []bool{len: f.insts.len}
	for work.len > 0 {
		id := work.pop()
		if id < 0 || id >= seen.len || seen[id] { continue }
		seen[id] = true
		if hidden[id] {
			hidden[id] = false
			work << likely_inputs(f, id)
		} else if likely_copy(f.insts[id].op) {
			work << likely_inputs(f, id)
		}
	}
	// Operations also serving code outside this presentation choice are not
	// evidence that a likely call/result hid their computation.
	mut served := []bool{len: f.insts.len}
	for id, inst in f.insts {
		if hidden[id] || likely_copy(inst.op) || inst.op in [.call, .unknown, .intrinsic] {
			continue
		}
		for operand in f.value_operands(id) {
			if operand >= 0 && hidden[operand] { served[operand] = true }
		}
	}
	for id in 0 .. hidden.len { if served[id] { hidden[id] = false } }
	return hidden
}

fn hidden_chains(f &Function, hidden &[]bool) []int {
	mut result := []int{}
	mut included := []bool{len: f.insts.len}
	for id in 0 .. hidden.len {
		if !hidden[id] { continue }
		mut stack := likely_inputs(f, id)
		mut seen := map[int]bool{}
		for stack.len > 0 && seen.len <= 4096 {
			value := stack.pop()
			if value < 0 || value >= f.insts.len || value in seen { continue }
			seen[value] = true
			if hidden[value] {
				if !included[id] {
					result << id
					included[id] = true
				}
				if !included[value] {
					result << value
					included[value] = true
				}
			} else if likely_copy(f.insts[value].op) {
				stack << likely_inputs(f, value)
			}
		}
	}
	return result
}

fn reaches_hidden(f &Function, starts &[]int, needed &[]bool, hidden &[]bool) bool {
	mut work := starts.clone()
	mut seen := []bool{len: f.insts.len}
	for work.len > 0 {
		id := work.pop()
		if id < 0 || id >= f.insts.len || seen[id] || needed[id] { continue }
		seen[id] = true
		if hidden[id] { return true }
		if f.insts[id].op in [.constant, .undef, .entry_reg, .get_reg, .call, .unknown,
			.intrinsic_result] || likely_frame_address(f, id) {
			continue
		}
		work << likely_inputs(f, id)
	}
	return false
}

pub fn check_likely(f &Function, shown &Presentation) !LikelyCheck {
	verdict := likely_decisions(f, shown)
	if verdict.hidden.len > 0 {
		return error('likely presentation hides a computation chain beginning at value ${verdict.hidden[0]}')
	}
	return verdict
}

fn likely_decisions(f &Function, shown &Presentation) LikelyCheck {
	mut decision := LikelyCheck{}
	if !shown.result_likely && !shown.calls.values().any(it.likely || it.open || it.args.any(it.likely_width)) {
		return decision
	}
	proven := proven_presentation(f, shown)
	hidden := hidden_computation(f, shown, &proven)
	decision.hidden = hidden_chains(f, &hidden)
	if decision.hidden.len == 0 { return decision }
	needed := presentation_needed(f, shown)
	mut offenders := []bool{len: f.insts.len}
	for id in decision.hidden { offenders[id] = true }
	for key, call in shown.calls {
		if !call.likely && !call.open && !call.args.any(it.likely_width) { continue }
		mut starts := []int{}
		for arg in proven.calls[key].args {
			if !arg.unread && arg.value >= 0 { starts << arg.value }
		}
		if reaches_hidden(f, &starts, &needed, &offenders) { decision.calls << key }
	}
	if shown.result_likely {
		mut starts := []int{}
		for block in f.blocks {
			if block.term.kind != .ret { continue }
			for reg in [result_register(f.abi), vector_result_register(f.abi)] {
				if reg < block.register_out.len && block.register_out[reg] >= 0 {
					starts << block.register_out[reg]
				}
			}
			if block.term.value >= 0 { starts << block.term.value }
		}
		decision.result = reaches_hidden(f, &starts, &needed, &offenders)
	}
	return decision
}

// Withdraw only the decisions responsible for hidden chains; retain unrelated
// inferred names and types. The IR and the independent AST stay unchanged.
pub fn protect_likely(f &Function, mut shown Presentation) LikelyCheck {
	mut all := LikelyCheck{}
	for _ in 0 .. shown.calls.len + 2 {
		decision := likely_decisions(f, &shown)
		if decision.hidden.len == 0 { break }
		proven := proven_presentation(f, &shown)
		all.hidden << decision.hidden
		if decision.calls.len == 0 && !decision.result {
			for key, call in shown.calls {
				if call.likely || call.open || call.args.any(it.likely_width) { all.calls << key }
			}
			all.result = all.result || shown.result_likely
			shown = proven.clone()
			break
		}
		for key in decision.calls {
			shown.calls[key] = proven.calls[key].clone()
			shown.vcalls.delete(key)
			all.calls << key
		}
		if decision.result {
			shown.result = proven.result.clone()
			shown.result_reg = proven.result_reg
			shown.result_regs = proven.result_regs.clone()
			shown.result_likely = false
			all.result = true
		}
	}
	return all
}
