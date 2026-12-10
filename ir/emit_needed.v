// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// Shared accounting for printing and the likely-fact computation check.
module ir

fn presentation_inline(f &Function, shown &Presentation) []bool {
	mut uses := []int{len: f.insts.len}
	for inst in f.insts {
		if inst.op == .nop { continue }
		for j in 0 .. inst.op.arity() { uses[inst.operand(j)]++ }
		if inst.op == .intrinsic {
			for value in f.intrinsics[int(inst.imm)].args { uses[value]++ }
		}
		if inst.op == .call {
			for value in f.calls[int(inst.imm)].args { uses[value]++ }
			if f.calls[int(inst.imm)].indirect >= 0 { uses[f.calls[int(inst.imm)].indirect]++ }
		}
	}
	for block in f.blocks {
		if block.term.cond >= 0 { uses[block.term.cond]++ }
		if block.term.value >= 0 { uses[block.term.value]++ }
		if block.term.kind == .ret {
			registers := if shown.result_regs.len > 0 {
				shown.result_regs.clone()
			} else {
				[shown.result_reg]
			}
			for reg in registers {
				if reg >= 0 && reg < block.register_out.len {
					value := block.register_out[reg]
					if value >= 0 && value < uses.len { uses[value]++ }
				}
			}
		}
		if block.term.kind == .tail_call && block.term.site >= 0 && block.term.site < f.calls.len {
			for value in f.calls[block.term.site].args { if value >= 0 { uses[value]++ } }
		}
	}
	for _, call in shown.calls {
		for arg in call.args { if arg.value >= 0 && arg.value < uses.len { uses[arg.value]++ } }
	}
	mut result := []bool{len: f.insts.len}
	mut depths := []int{len: f.insts.len}
	for id, inst in f.insts {
		mut depth := 1
		for j in 0 .. inst.op.arity() {
			operand := inst.operand(j)
			if operand >= id {
				depth = 100
				break
			}
			if depths[operand] + 1 > depth { depth = depths[operand] + 1 }
		}
		result[id] = id !in shown.value_names && (inst.op == .constant
			|| (inst.op.is_pure() && inst.op != .undef && !inst.op.may_trap() && uses[id] == 1 && depth <= 24))
		depths[id] = if result[id] { depth } else { 0 }
	}
	inline_virtual_loads(f, shown, mut result)
	return result
}

fn presented_operands(f &Function, id int, shown &Presentation) []int {
	if id in shown.frame_values || id in shown.stack_inputs { return []int{} }
	inst := f.insts[id]
	if inst.op == .call {
		mut values := []int{}
		if call := shown.calls[id] {
			for arg in call.args { if !arg.unread && arg.value >= 0 { values << arg.value } }
		} else {
			values << f.calls[int(inst.imm)].args
		}
		if f.calls[int(inst.imm)].indirect >= 0 { values << f.calls[int(inst.imm)].indirect }
		return values
	}
	return f.value_operands(id)
}

fn presentation_needed(f &Function, shown &Presentation) []bool {
	inlined := presentation_inline(f, shown)
	mut needed := []bool{len: f.insts.len}
	mut work := []int{}
	for id, inst in f.insts { if inst.op != .nop && !inlined[id] { work << id } }
	for bid, block in f.blocks {
		term := block.term
		if term.cond >= 0 { work << term.cond }
		if term.kind == .ret {
			if shown.has_interface && shown.result.kind == .void_ && shown.result_regs.len == 0 {
				continue
			}
			registers := if shown.result_regs.len > 0 {
				shown.result_regs.clone()
			} else {
				[shown.result_reg]
			}
			mut found := false
			for reg in registers {
				if reg >= 0 && reg < block.register_out.len && block.register_out[reg] >= 0 {
					work << block.register_out[reg]
					found = true
				}
			}
			if !found && term.value >= 0 { work << term.value }
		} else {
			if term.value >= 0 { work << term.value }
			if term.kind == .tail_call && term.site >= 0 && term.site < f.calls.len {
				if call := shown.calls[-1 - bid] {
					for arg in call.args { if !arg.unread && arg.value >= 0 { work << arg.value } }
				} else {
					work << f.calls[term.site].args
				}
			}
		}
	}
	for work.len > 0 {
		id := work.pop()
		if id < 0 || id >= needed.len || needed[id] { continue }
		needed[id] = true
		work << presented_operands(f, id, shown)
	}
	return needed
}
