// Calling-convention summaries computed to a fixed point over the call graph.
// Only read sets narrow calls; heuristics never rewrite instruction semantics.
module analysis

import discover
import ir

pub struct Summary {
pub:
	address        u64
	parameter_mask u64
	writes         u64
	unknown        bool
}

fn abi_mask(abi ir.Abi) u64 {
	mut mask := u64(0)
	for reg in ir.call_input_registers(abi) { mask |= u64(1) << decoder_root(reg) }
	return mask
}

fn decoder_root(reg int) int {
	if reg >= 134 && reg <= 165 { return reg - 134 }
	if reg >= 170 && reg < 234 { return 32 + (reg - 170) / 2 }
	if reg >= 134 { return -1 }
	return if reg >= 70 && reg < 134 {
		if (reg - 70) % 4 < 2 { 23 + (reg - 70) / 4 } else { 39 + (reg - 70) / 4 }
	} else {
		reg
	}
}

pub fn summarize(program &discover.Program, abi ir.Abi) []Summary {
	mut indices := map[u64]int{}
	for i, f in program.functions { indices[f.address] = i }
	n := program.functions.len
	mut callers := [][]int{len: n}
	for i in 0 .. n {
		dependencies := summary_dependencies(&program.functions[i], &indices)
		for callee in dependencies { callers[callee] << i }
	}
	mut masks := []u64{len: n}
	mut writes := []u64{len: n}
	mut uncertain := []bool{len: n}
	mut pending := []bool{len: n, init: true}
	mut queue := []int{cap: n}
	for i in 0 .. n { queue << i }
	mut cursor := 0
	// Masks only grow. Recompute a caller only when one of the summaries it
	// consumes gains an argument; unrelated functions need no further scans.
	// Queue membership also coalesces changes from several callees.
	for cursor < queue.len {
		i := queue[cursor]
		cursor++
		pending[i] = false
		mask, written, unknown := read_before_write(&program.functions[i], &indices, &masks, abi)
		writes[i] = written
		uncertain[i] = unknown
		joined := masks[i] | mask
		if joined == masks[i] { continue }
		masks[i] = joined
		for caller in callers[i] {
			if !pending[caller] {
				queue << caller
				pending[caller] = true
			}
		}
	}
	mut summaries := []Summary{cap: n}
	for i, f in program.functions {
		summaries << Summary{ address: f.address, parameter_mask: masks[i], writes: writes[i], unknown: uncertain[i] }
	}
	return summaries
}

// Match every inter-function summary lookup in read_before_write: instruction
// calls, recorded tail calls, and CFG edges outside the function's own blocks.
fn summary_dependencies(f &discover.Function, indices &map[u64]int) []int {
	mut dependencies := map[int]bool{}
	for ins in f.instructions {
		if ins.flow in [.call, .indirect_call] && ins.has_target {
			if target := (*indices)[ins.target] { dependencies[target] = true }
		}
	}
	for call in f.calls {
		if call.tail {
			if target := (*indices)[call.target] { dependencies[target] = true }
		}
	}
	mut heads := map[u64]bool{}
	for block in f.blocks { heads[block.address] = true }
	for block in f.blocks {
		for edge in block.edges {
			if edge.target in heads { continue }
			if target := (*indices)[edge.target] { dependencies[target] = true }
		}
	}
	return dependencies.keys()
}

fn read_before_write(f &discover.Function, indices &map[u64]int, masks &[]u64, abi ir.Abi) (u64, u64, bool) {
	n := f.blocks.len
	mut heads := map[u64]int{}
	for i, b in f.blocks { heads[b.address] = i }
	mut uses := []u64{len: n}
	mut defs := []u64{len: n}
	mut all_writes := u64(0)
	mut unknown := false
	for bi, b in f.blocks {
		if b.end in [.indirect_jump, .invalid] { unknown = true }
		for id in b.instructions {
			ins := &f.instructions[id]
			mut reads := u64(0)
			mut written := u64(0)
			for reg in ins.read_regs.roots() {
				root := decoder_root(reg)
				if root >= 0 && root < 64 { reads |= u64(1) << root }
			}
			for reg in ins.write_regs.roots() {
				root := decoder_root(reg)
				if root >= 0 && root < 64 { written |= u64(1) << root }
			}
			if !ins.is_arm64 && ins.mnemonic in ['xor', 'sub', 'pxor'] && ins.visible_count >= 2 && ins.operands[0].kind == .reg && ins.operands[1].kind == .reg && ins.operands[0].reg == ins.operands[1].reg {
				reg := decoder_root(ins.operands[0].reg.root())
				if reg >= 0 && reg < 64 { reads &= ~(u64(1) << reg) }
			}
			if ins.flow in [.call, .indirect_call] {
				if ins.has_target && ins.target in *indices {
					reads |= (*masks)[(*indices)[ins.target]]
				} else {
					reads |= abi_mask(abi)
					unknown = true
				}
				for reg in ir.caller_saved_registers(abi) {
					root := decoder_root(reg)
					if root >= 0 && root < 64 { written |= u64(1) << root }
				}
			}
			uses[bi] |= reads & ~defs[bi]
			mut full_defs := written
			for operand in ins.operands {
				if operand.kind == .reg && operand.write && (operand.conditional_write || (operand.reg.is_gpr() && operand.width < 32) || (operand.reg.width() > 64 && operand.width < operand.reg.width())) {
					reg := decoder_root(operand.reg.root())
					if reg >= 0 && reg < 64 { full_defs &= ~(u64(1) << reg) }
					if !ins.is_arm64 && reg >= 23 && reg < 39 && operand.conditional_write {
						full_defs &= ~(u64(1) << (reg + 16))
					}
				}
			}
			defs[bi] |= full_defs
			all_writes |= written
		}
		if b.end == .tail_call {
			mut target_mask := abi_mask(abi)
			mut known_target := false
			for call in f.calls {
				if call.tail && call.address >= b.address && call.address < b.end_address && call.target in *indices {
					target_mask = (*masks)[(*indices)[call.target]]
					known_target = true
				}
			}
			if !known_target { unknown = true }
			uses[bi] |= target_mask & ~defs[bi]
		}
	}
	mut live := []u64{len: n}
	mut changed := true
	for changed {
		changed = false
		for bi := n - 1; bi >= 0; bi-- {
			mut after := if f.blocks[bi].end in [.indirect_jump, .invalid] {
				abi_mask(abi)
			} else {
				u64(0)
			}
			for edge in f.blocks[bi].edges {
				if edge.target in heads {
					after |= live[heads[edge.target]]
				} else if edge.target in *indices {
					after |= (*masks)[(*indices)[edge.target]]
				} else {
					after |= abi_mask(abi)
				}
			}
			before := uses[bi] | (after & ~defs[bi])
			if before != live[bi] {
				live[bi] = before
				changed = true
			}
		}
	}
	entry := if f.address in heads { live[heads[f.address]] } else { abi_mask(abi) }
	return entry & abi_mask(abi), all_writes, unknown
}

// refine_calls only removes snapshot arguments the callee provably does not read.
// Unknown/import/indirect calls retain the full ABI candidate list with a likely mark.
pub fn refine_calls(mut f ir.Function, summaries &[]Summary) {
	mut lookup := map[u64]u64{}
	for summary in *summaries { lookup[summary.address] = summary.parameter_mask }
	for i in 0 .. f.calls.len {
		target := f.calls[i].target
		if target == 0 || target !in lookup || f.calls[i].indirect >= 0 { continue }
		mask := lookup[target]
		mut args := []int{}
		mut regs := []int{}
		for j in 0 .. f.calls[i].args.len {
			if j >= f.calls[i].arg_regs.len { break }
			reg := f.calls[i].arg_regs[j]
			root := decoder_root(reg)
			if root >= 0 && root < 64 && mask & (u64(1) << root) != 0 {
				args << f.calls[i].args[j]
				regs << reg
			}
		}
		f.calls[i].args = args
		f.calls[i].arg_regs = regs
		// The unread registers are proven; complete C prototypes and stack
		// arguments still require presentation inference.
		f.calls[i].likely = true
	}
}
