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
		if f.blocks[bi].end == .indirect_jump && f.blocks[bi].table < 0 {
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
				if last_call >= 0 {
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
		}
	}
	for i in 0 .. f.calls.len {
		origin := f.calls[i].argument_origin
		if origin == 0 { continue }
		for b in f.blocks {
			if b.address <= f.calls[i].address && f.calls[i].address < b.end_address && origin < b.address {
				f.calls[i].heuristic = true
				f.diagnostics << '0x${f.calls[i].address:x}: argument-dependent noreturn cut crosses a join; retained as a heuristic'
			}
		}
	}
	for table in f.tables {
		if !table.bound_proven {
			f.diagnostics << '0x${table.jump:x}: jump table without a proven selector bound; dynamic fallback retained'
		}
	}
	f.calls.sort(a.address < b.address)
	mut live_calls := []Call{}
	for call in f.calls {
		for block in f.blocks {
			if call.address >= block.address && call.address < block.end_address {
				live_calls << call.clone()
				break
			}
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
