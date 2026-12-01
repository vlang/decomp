// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-emit/assigned.rs: definite assignment over actual statement control flow.
module ir

struct AssignedBlock {
	start int
	end   int
mut:
	next     []int
	previous []int
}

fn assignment_successors(ast &AstProgram, pc int) []int {
	s := ast.statements[pc]
	if s.kind == .jump { return [s.target] }
	if s.kind == .branch {
		return if s.target == s.other { [s.target] } else { [s.target, s.other] }
	}
	if s.kind in [.return_value, .terminal] { return []int{} }
	if s.kind == .evaluate {
		inst := ast.function.insts[s.value]
		if inst.op == .call && ast.function.calls[int(inst.imm)].no_return { return []int{} }
	}
	return if pc + 1 < ast.statements.len { [pc + 1] } else { []int{} }
}

fn assigned_reads(ast &AstProgram, statement Statement) []int {
	if statement.kind in [.branch, .return_value] {
		return if statement.value >= 0 { [statement.value] } else { []int{} }
	}
	if statement.kind == .terminal && statement.block >= 0 {
		term := ast.function.blocks[statement.block].term
		mut reads := []int{}
		if term.value >= 0 { reads << term.value }
		if term.kind == .tail_call && term.site >= 0 { reads << ast.function.calls[term.site].args }
		return reads
	}
	if statement.kind != .evaluate { return []int{} }
	inst := ast.function.insts[statement.value]
	mut reads := []int{}
	for i in 0 .. inst.op.arity() { reads << inst.operand(i) }
	if inst.op == .call {
		site := &ast.function.calls[int(inst.imm)]
		reads << site.args
		if site.indirect >= 0 { reads << site.indirect }
	}
	if inst.op == .intrinsic { reads << ast.function.intrinsics[int(inst.imm)].args }
	if inst.op == .copy_in { reads << ast.function.insts.len + int(inst.imm) }
	return reads
}

fn assigned_def(ast &AstProgram, statement Statement) int {
	if statement.kind != .evaluate { return -1 }
	inst := ast.function.insts[statement.value]
	if inst.op == .copy_out { return ast.function.insts.len + int(inst.imm) }
	return if inst.op.has_value() { statement.value } else { -1 }
}

// The meet is intersection: an assignment is available only on every incoming
// path. Gotos into nested regions and loop back edges use the same tape graph.
pub fn check_assigned(ast &AstProgram, unreachable_reads bool) ! {
	if ast.statements.len == 0 { return error('assigned: empty statement program') }
	mut leaders := []bool{len: ast.statements.len}
	leaders[0] = true
	for pc, statement in ast.statements {
		is_noreturn := statement.kind == .evaluate && ast.function.insts[statement.value].op == .call && ast.function.calls[int(ast.function.insts[statement.value].imm)].no_return
		if statement.kind in [.jump, .branch, .return_value, .terminal] || is_noreturn {
			for target in assignment_successors(ast, pc) {
				if target >= 0 && target < leaders.len { leaders[target] = true }
			}
			if pc + 1 < leaders.len { leaders[pc + 1] = true }
		}
	}
	mut blocks := []AssignedBlock{}
	mut owner := []int{len: leaders.len}
	mut begin := 0
	for i := 1; i <= leaders.len; i++ {
		if i < leaders.len && !leaders[i] { continue }
		for pc in begin .. i { owner[pc] = blocks.len }
		blocks << AssignedBlock{ start: begin, end: i }
		begin = i
	}
	for b in 0 .. blocks.len {
		for target in assignment_successors(ast, blocks[b].end - 1) {
			if target < 0 || target >= owner.len { return error('assigned: invalid target') }
			other := owner[target]
			blocks[b].next << other
			blocks[other].previous << b
		}
	}
	mut reachable := []bool{len: blocks.len}
	mut pending := [0]
	reachable[0] = true
	for pending.len > 0 {
		b := pending.pop()
		for next in blocks[b].next {
			if !reachable[next] {
				reachable[next] = true
				pending << next
			}
		}
	}
	value_count := ast.function.insts.len + ast.function.local_bits.len
	// The instruction arena keeps stable IDs after optimization removes values.
	// Only values read by checked statements need a dataflow column. Projection
	// onto these columns preserves intersection and union with generated values.
	mut columns := map[int]int{}
	for b, block in blocks {
		if !reachable[b] && !unreachable_reads { continue }
		for pc in block.start .. block.end {
			for value in assigned_reads(ast, ast.statements[pc]) {
				if value >= 0 && value < value_count && value !in columns {
					columns[value] = columns.len
				}
			}
		}
	}
	words := (columns.len + 63) / 64
	// Even an empty domain must reach the ordered read checks below: an invalid
	// read has no column, and must still be rejected at its original statement.
	if u64(words) * u64(blocks.len) > 16777216 {
		return error('assigned: statement dataflow exceeds 128 MiB bound')
	}
	mut top := []u64{len: words, init: ~u64(0)}
	last_bits := columns.len % 64
	if words > 0 && last_bits != 0 {
		top[words - 1] = (u64(1) << last_bits) - 1
	}
	// Padding is outside the assignment domain. Keeping it clear prevents
	// nonsemantic bits from propagating through the graph and delaying settling.
	mut incoming := [][]u64{len: blocks.len, init: top.clone()}
	mut outgoing := incoming.clone()
	mut generated := [][]u64{len: blocks.len, init: []u64{len: words}}
	mut anywhere := []u64{len: words}
	for b, block in blocks {
		for pc in block.start .. block.end {
			defined := assigned_def(ast, ast.statements[pc])
			if column := columns[defined] {
				generated[b][column / 64] |= u64(1) << (column % 64)
				anywhere[column / 64] |= u64(1) << (column % 64)
			}
		}
	}
	mut settled := false
	for _ in 0 .. 10000 {
		mut changed := false
		for b, block in blocks {
			if !reachable[b] { continue }
			mut state := if b == 0 { []u64{len: words} } else { top.clone() }
			for previous in block.previous {
				if !reachable[previous] { continue }
				for word in 0 .. words { state[word] &= outgoing[previous][word] }
			}
			if incoming[b] != state {
				incoming[b] = state.clone()
				changed = true
			}
			for word in 0 .. words { state[word] |= generated[b][word] }
			if outgoing[b] != state {
				outgoing[b] = state.clone()
				changed = true
			}
		}
		if !changed {
			settled = true
			break
		}
	}
	if !settled { return error('assigned: dataflow did not settle in 10000 passes') }
	for b, block in blocks {
		if !reachable[b] && !unreachable_reads { continue }
		mut state := if reachable[b] { incoming[b].clone() } else { anywhere.clone() }
		for pc in block.start .. block.end {
			statement := ast.statements[pc]
			for value in assigned_reads(ast, statement) {
				column := columns[value] or { -1 }
				if value < 0 || value >= value_count || column < 0 || state[column / 64] & (u64(1) << (column % 64)) == 0 {
					return error('assigned: value ${value} read before assignment at statement ${pc}')
				}
			}
			defined := assigned_def(ast, statement)
			if column := columns[defined] {
				state[column / 64] |= u64(1) << (column % 64)
			}
		}
	}
}
