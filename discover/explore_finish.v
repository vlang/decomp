// SPDX-License-Identifier: MIT
// fd-discover/explore.rs: depth-qualified exits and fragment boundary evidence.
module discover

import image

fn finish_exploration(img &image.Image, ctx &DiscoveryContext, mut f Function, w &WalkState, candidate bool) {
	analyze_depths(mut f, ctx.entry_at(f.address), &ctx.anchors)
	f.exits.clear()
	f.tail_targets.clear()
	f.unresolved_table_like = 0
	f.unresolved_other = 0
	for bi in 0 .. f.blocks.len {
		if f.blocks[bi].instructions.len == 0 { continue }
		last_id := f.blocks[bi].instructions.last()
		jump := f.instructions[last_id].address
		if f.blocks[bi].end == .indirect_jump && f.blocks[bi].table < 0 && !f.blocks[bi].override_targets {
			proof := prove_jump(img, ctx, &f, bi, candidate, true)
			if proof.pointer && f.blocks[bi].stack_depth == 0 {
				f.blocks[bi].end = .tail_call
				append_tail(img, mut f, jump, 0, 0, true)
			} else if proof.table_like {
				f.unresolved_table_like++
				f.diagnostics << '0x${jump:x}: indexed load feeds the jump but no table was proven'
			} else {
				f.unresolved_other++
			}
		}
		// A fall-in across incompatible frame depths cannot follow a returning
		// call. Only padding may lie between that call and the boundary.
		if f.blocks[bi].end == .tail_call && f.instructions[last_id].flow !in [.jump, .indirect_jump] && f.blocks[bi].edges.len > 0 {
			depth := f.blocks[bi].stack_depth
			target := f.blocks[bi].edges[0].target
			expected := ctx.entry_at(target)
			if depth != unknown_depth && depth != 0 && expected != unknown_depth {
				mut last_call := -1
				for i, call in f.calls {
					if !call.tail && call.address >= f.blocks[bi].address && call.address < f.blocks[bi].end_address {
						last_call = i
					}
				}
				if last_call >= 0 && f.calls[last_call].address !in ctx.call_returns && !ctx.declared_returning(f.calls[last_call].target, f.calls[last_call].slot) && !f.calls[last_call].asserted {
					call_address := f.calls[last_call].address
					mut call_position := -1
					mut only_padding := true
					for pos, id in f.blocks[bi].instructions {
						if f.instructions[id].address == call_address { call_position = pos }
						if call_position >= 0 && pos > call_position && !f.instructions[id].is_padding() {
							only_padding = false
						}
					}
					if call_position >= 0 && only_padding && (expected != depth || call_position + 1 < f.blocks[bi].instructions.len) {
						call_id := f.blocks[bi].instructions[call_position]
						f.blocks[bi].instructions = f.blocks[bi].instructions[..call_position + 1].clone()
						f.blocks[bi].end_address = f.instructions[call_id].next_address()
						f.blocks[bi].end = .noreturn
						f.blocks[bi].edges.clear()
						f.calls[last_call].noreturn = true
						f.calls[last_call].heuristic = true
						f.diagnostics << '0x${call_address:x}: call taken not to return: fallthrough crosses a function boundary with a frame on the stack'
					}
				}
			}
		}
		for edge in f.blocks[bi].edges {
			if _ := f.block_at(edge.target) {
			} else {
				f.exits << Exit{ address: jump, target: edge.target, depth: f.blocks[bi].stack_depth }
				if f.blocks[bi].end == .branch {
					append_tail(img, mut f, jump, edge.target, 0, false)
				}
			}
			if f.blocks[bi].end in [.jump, .branch, .tail_call] && edge.target != f.address && f.blocks[bi].stack_depth == 0 && follows_fill(img, edge.target) && !fill_is_code(img, w, edge.target) {
				mut in_table := false
				for table in f.tables { if edge.target in table.targets { in_table = true } }
				if !in_table && edge.target !in ctx.strong && edge.target !in f.tail_targets {
					f.tail_targets << edge.target
				}
			}
			if f.blocks[bi].end == .jump && f.blocks[bi].stack_depth == 0 && f.instructions[last_id].flow == .jump && edge.target !in ctx.entries && edge.target !in f.tail_targets && padded_elf_leaf(img, &f, edge.target) {
				f.tail_targets << edge.target
			}
		}
	}
	for i in 0 .. f.calls.len {
		origin := f.calls[i].argument_origin
		if origin == 0 { continue }
		for bi in 0 .. f.blocks.len {
			b := &f.blocks[bi]
			if b.address <= f.calls[i].address && f.calls[i].address < b.end_address && origin < b.address {
				f.calls[i].heuristic = true
				f.diagnostics << '0x${f.calls[i].address:x}: argument-dependent noreturn cut crosses a join; retained as a heuristic'
			}
		}
	}
	for table in f.tables {
		if !table.bound_proven && !table.asserted {
			f.diagnostics << '0x${table.jump:x}: jump table without a proven selector bound; dynamic fallback retained'
		}
	}
	apply_call_return_overrides(ctx, mut f)
	f.calls.sort(a.address < b.address)
	mut live_calls := []Call{}
	mut bi := 0
	for i in 0 .. f.calls.len {
		call := &f.calls[i]
		// Calls and blocks are sorted by address. Skip blocks ending before the call.
		for bi < f.blocks.len && f.blocks[bi].end_address <= call.address { bi++ }
		if bi == f.blocks.len { break }
		if f.blocks[bi].address <= call.address {
			// A speculative fall-in can become a nonreturning call after frame
			// analysis. Its synthetic tail record no longer describes an edge in
			// the final graph, even when it shares the surviving call's address.
			if call.tail && f.blocks[bi].end !in [.tail_call, .branch] { continue }
			live_calls << call.clone()
		}
	}
	f.calls = live_calls
	f.blocked.sort()
	f.tail_targets.sort()
	f.size = 0
	for b in f.blocks { f.size += b.end_address - b.address }
	// A direct tail jump to a PLT entry can be an argument-transforming wrapper.
	// Only the indirect transfer through the import slot is the import thunk.
	if f.blocks.len == 1 && f.blocks[0].end == .tail_call && f.calls.len == 1 && f.calls[0].tail && f.calls[0].import_index >= 0 && f.calls[0].indirect && f.calls[0].slot != 0 {
		f.import_thunk = true
		if f.name.starts_with('sub_') { f.name = f.calls[0].name.clone() }
	}
	f.thunk = thunk_shape(f)
}

fn all_nops(img &image.Image, from u64, to u64) bool {
	mut at := from
	for at < to {
		ins := decode_at(img, at) or { return false }
		if ins.mnemonic != 'nop' || ins.next_address() > to { return false }
		at = ins.next_address()
	}
	return true
}

// A stripped compiler-generated leaf can be reachable only by a tail jump.
// Require padding on both sides, an independent return block, and one incoming
// edge so a switch case, loop, or shared epilogue remains part of its owner.
fn padded_elf_leaf(img &image.Image, f &Function, target u64) bool {
	if img.format != .elf || img.arch != .x86_64 || target < 16 || target >= f.address || target & 15 != 0 {
		return false
	}
	id := f.block_at(target) or { return false }
	block := &f.blocks[id]
	if block.end != .ret || block.stack_depth != 0 || block.end_address >= f.address || f.address - block.end_address > 15 || !all_nops(img, block.end_address, f.address) {
		return false
	}
	for call in f.calls {
		if call.address >= target && call.address < block.end_address { return false }
	}
	mut incoming := 0
	for other in f.blocks {
		for edge in other.edges {
			if edge.target == target { incoming++ }
		}
	}
	if incoming != 1 { return false }
	for start in target - 15 .. target {
		if (img.read_u8(start - 1) or { u8(0) }) == 0xc3 && all_nops(img, start, target) {
			return true
		}
	}
	return false
}

fn fill_is_code(img &image.Image, w &WalkState, target u64) bool {
	if img.arch == .aarch64 { return target < 4 || w.covered.get(target - 4) }
	if target < 16 { return true }
	mut address := target
	for address > target - 16 {
		address--
		if (img.read_u8(address) or { u8(0) }) != 0xcc { break }
		if w.covered.get(address) { return true }
	}
	return false
}

fn thunk_shape(f &Function) Thunk {
	if f.blocks.len != 1 || f.blocks[0].end != .tail_call || f.size > 16 || f.import_thunk {
		return Thunk{}
	}
	ids := &f.blocks[0].instructions
	if ids.len == 0 || ids.len > 3 { return Thunk{} }
	last := &f.instructions[ids.last()]
	if ids.len == 1 {
		if last.flow == .jump && last.has_target {
			return Thunk{ kind: .jump, target: last.target }
		}
		if last.flow == .indirect_jump && last.visible_count > 0 && last.operands[0].kind == .reg && last.operands[0].reg == .rax {
			return Thunk{ kind: .jump_rax }
		}
	}
	if ids.len != 2 { return Thunk{} }
	first := &f.instructions[(*ids)[0]]
	if last.flow == .jump && last.has_target && first.visible_count >= 2 && first.operands[0].kind == .reg && first.operands[0].reg == .rcx {
		mut delta := i64(2147483648)
		if first.mnemonic in ['add', 'sub'] && first.operands[1].kind == .imm {
			delta = i64(first.operands[1].immediate)
			if first.mnemonic == 'sub' && delta != i64(-9223372036854775807) - 1 { delta = -delta }
		}
		if first.mnemonic == 'lea' && first.operands[1].kind == .memory && first.operands[1].mem.base == .rcx && first.operands[1].mem.index == .none {
			delta = first.operands[1].mem.displacement
		}
		if delta >= -2147483648 && delta <= 2147483647 {
			return Thunk{ kind: .this_adjust, target: last.target, delta: i32(delta) }
		}
	}
	if first.mnemonic == 'mov' && first.visible_count == 2 && first.operands[0].reg == .rax && first.operands[1].kind == .memory && first.operands[1].mem.base == .rcx && first.operands[1].mem.index == .none && first.operands[1].mem.displacement == 0 && last.flow == .indirect_jump && last.visible_count > 0 && last.operands[0].kind == .memory {
		mem := &last.operands[0].mem
		if mem.base == .rax && mem.index == .none && mem.segment !in [.fs, .gs] && mem.displacement >= 0 && u64(mem.displacement) <= 0xffffffff {
			return Thunk{ kind: .virtual_call, offset: u32(mem.displacement) }
		}
	}
	return Thunk{}
}
