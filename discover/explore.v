// SPDX-License-Identifier: MIT
// fd-discover/explore.rs: recursive descent and final-graph proof revalidation.
module discover

import image

struct WalkState {
mut:
	decoded       map[u64]int
	covered       CodeBits
	leaders       map[u64]bool
	successors    map[u64][]u64
	ends          map[u64]End
	tables        map[u64]int
	pointers      map[u64]bool
	queue         []u64
	decoded_count int
	failed        bool
	cutoff        bool
}

fn foreign_boundary(ctx &DiscoveryContext, entry u64, target u64, candidate bool) bool {
	return ctx.outside_function(entry, target) || (target != entry && target in ctx.entries) || ctx.foreign_part(target, entry) || (candidate && ctx.frozen.get(target))
}

fn record_references(img &image.Image, mut f Function, id int) {
	ins := &f.instructions[id]
	for op in ins.operands {
		if op.kind == .memory && op.mem.has_absolute {
			f.references << Reference{
				function: f.address
				address:  ins.address
				target:   op.mem.absolute
				kind:     if op.mem.address_only {
					'address'
				} else if op.write {
					'write'
				} else {
					'read'
				}
				width:    op.width
			}
		}
	}
	if img.pointers.len == 0 && ins.mnemonic in ['mov', 'push'] && ins.visible_count > 0 {
		op := &ins.operands[ins.visible_count - 1]
		if op.kind == .imm && img.is_executable(op.immediate) {
			f.references << Reference{ function: f.address, address: ins.address, target: op.immediate, kind: 'address', width: op.width }
		}
	}
}

fn append_tail(img &image.Image, mut f Function, address u64, target u64, slot u64, indirect bool) {
	for i in 0 .. f.calls.len {
		if f.calls[i].address == address && f.calls[i].tail { return }
	}
	f.calls << Call{ caller: f.address, address: address, target: target, slot: slot, name: import_name(img, target, slot), indirect: indirect, tail: true, import_index: import_index(img, target, slot) }
}

fn walk_targets(img &image.Image, ctx &DiscoveryContext, options &Options, mut f Function, mut w WalkState, candidate bool, budget int) {
	for w.queue.len > 0 && !w.cutoff && !(candidate && w.failed) {
		start := w.queue.pop()
		if start in w.decoded {
			w.leaders[start] = true
			continue
		}
		if w.covered.get(start) || foreign_boundary(ctx, f.address, start, candidate) { continue }
		if _ := range_at(&ctx.data, start) {
			w.failed = true
			continue
		}
		mut address := start
		mut cursor := CursorFacts{}
		mut previous := u64(0)
		for {
			if address in w.decoded {
				w.leaders[address] = true
				break
			}
			if foreign_boundary(ctx, f.address, address, candidate) {
				if previous != 0 {
					w.ends[previous] = .tail_call
					append_tail(img, mut f, previous, address, 0, false)
				}
				break
			}
			if w.decoded_count >= options.max_instructions || w.decoded_count >= budget {
				w.cutoff = true
				if w.decoded_count >= options.max_instructions {
					f.unknown_flow = true
					f.diagnostics << '0x${address:x}: function instruction budget exceeded'
				}
				break
			}
			if _ := range_at(&ctx.data, address) {
				f.unknown_flow = true
				w.failed = true
				f.diagnostics << '0x${address:x}: code runs into data'
				if previous != 0 { w.ends[previous] = .invalid }
				break
			}
			ins := decode_context(img, ctx, address) or {
				f.invalid = true
				w.failed = true
				f.diagnostics << '0x${address:x}: ${err.msg()}'
				if previous != 0 { w.ends[previous] = .invalid }
				break
			}
			next := ins.next_address()
			mut overlaps := ins.length <= 0 || next <= address
			if ctx.outside_function(f.address, next - 1) {
				overlaps = true
				f.diagnostics << '0x${address:x}: instruction crosses asserted function end'
			}
			for at := address + 1; at < next; at++ {
				if at in ctx.entries || at in ctx.parts || w.covered.get(at) || (candidate && ctx.frozen.get(at)) {
					overlaps = true
					break
				}
			}
			if _ := range_boundary(&ctx.data, address, next) { overlaps = true }
			if overlaps {
				f.unknown_flow = true
				w.failed = true
				f.diagnostics << '0x${address:x}: instruction overlaps another code or data boundary'
				if previous != 0 { w.ends[previous] = .invalid }
				break
			}
			cursor.observe(&ins)
			if candidate && suspicious(&ins, follows_fill(img, f.address)) {
				f.suspicious = true
				w.failed = true
			}
			id := f.instructions.len
			w.decoded[address] = id
			w.covered.set_range(address, next)
			w.decoded_count++
			f.size += u64(ins.length)
			f.instructions << ins
			record_references(img, mut f, id)
			if img.arch == .aarch64 && cursor.arm_reference != 0 && !f.references.any(it.address == address && it.target == cursor.arm_reference) {
				f.references << Reference{
					function: f.address
					address:  address
					target:   cursor.arm_reference
					width:    cursor.arm_reference_width
					kind:     if cursor.arm_reference_kind == 1 {
						'address'
					} else if cursor.arm_reference_kind == 3 {
						'write'
					} else {
						'read'
					}
				}
			}
			instruction := &f.instructions[id]
			mut successors := []u64{}
			mut end := End.fallthrough
			if instruction.flow in [.call, .indirect_call] {
				mut slot := instruction.constant_memory_address() or { u64(0) }
				if slot == 0 && (img.arch == .aarch64 || cursor.call_slot in img.guard_slots) {
					slot = cursor.call_slot
				}
				mut target := if img.arch == .aarch64 && !instruction.has_target {
					cursor.call_target
				} else {
					instruction.target
				}
				mut index := import_index(img, target, slot)
				if index < 0 && slot != 0 {
					target = exact_pointer(img, slot, slot in img.guard_slots) or { 0 }
				}
				if img.arch == .x86_64 && target == next && instruction.flow == .call { target = 0 }
				mut origin := cursor.argument_noreturn(img, index)
				mut never := ctx.call_noreturn(target, slot, origin)
				mut explicit_targets := []u64{}
				mut complete := false
				mut assertion := ''
				if forced := ctx.target_overrides[address] {
					explicit_targets = ctx.override_destinations[address].clone()
					complete = forced.complete
					target = if complete && explicit_targets.len == 1 {
						explicit_targets[0]
					} else {
						u64(0)
					}
					slot = 0
					index = import_index(img, target, slot)
					origin = 0
					never = complete
					for destination in explicit_targets {
						if !ctx.call_noreturn(destination, 0, 0) { never = false }
					}
					kind := '${if complete { 'exhaustive' } else { 'partial' }} indirect call targets'
					assertion = assertion_text(&kind, address, &forced.by, &forced.note)
					if assertion !in f.diagnostics { f.diagnostics << assertion.clone() }
				}
				if ctx.declared_returning(target, slot) { origin = 0 }
				if behavior := ctx.call_returns[address] {
					never = behavior.noreturn
					origin = 0
				}
				f.calls << Call{ caller: f.address, address: address, target: target, slot: slot, name: import_name(img, target, slot), indirect: instruction.flow == .indirect_call && target == 0, noreturn: never, import_index: index, argument_origin: origin, targets: explicit_targets, targets_complete: complete, asserted: assertion.len > 0, assertion: assertion }
				cursor.after_call(img, index, address)
				if never { end = .noreturn } else { successors << next }
			} else if instruction.flow == .conditional_jump {
				end = .branch
				if instruction.has_target {
					successors << instruction.target
					w.leaders[instruction.target] = true
				}
				successors << next
				w.leaders[next] = true
			} else if instruction.flow == .jump {
				if !instruction.has_target {
					end = .invalid
					f.unknown_flow = true
				} else {
					target := instruction.target
					successors << target
					w.leaders[target] = true
					if !ctx.is_code(img, target) {
						end = .invalid
						f.unknown_flow = true
						f.diagnostics << '0x${address:x}: jump outside executable memory'
					} else if foreign_boundary(ctx, f.address, target, candidate) {
						end = .tail_call
						f.calls << Call{ caller: f.address, address: address, target: target, name: import_name(img, target, 0), tail: true, import_index: import_index(img, target, 0) }
					} else {
						end = .jump
					}
				}
			} else if instruction.flow == .indirect_jump && address in ctx.target_overrides {
				forced := ctx.target_overrides[address].clone()
				end = .indirect_jump
				successors = ctx.override_destinations[address].clone()
				for target in successors { w.leaders[target] = true }
				kind := '${if forced.complete { 'exhaustive' } else { 'partial' }} indirect jump targets'
				assertion := assertion_text(&kind, address, &forced.by, &forced.note)
				if assertion !in f.diagnostics { f.diagnostics << assertion.clone() }
				if forced.table_count > 0 {
					w.tables[address] = f.tables.len
					f.tables << JumpTable{
						jump:         address
						address:      forced.table_address
						encoding:     table_encoding(&forced)
						targets:      successors.clone()
						bound_proven: forced.complete
						extents:      [CodeRange{ start: forced.table_address, end: forced.table_address + u64(forced.table_count) * u64(forced.table_entry_size) }]
						asserted:     true
						assertion:    assertion
					}
				}
			} else if instruction.flow == .indirect_jump {
				mut slot := instruction.constant_memory_address() or { u64(0) }
				if slot == 0 && (img.arch == .aarch64 || cursor.call_slot in img.guard_slots) {
					slot = cursor.call_slot
				}
				index := import_index(img, 0, slot)
				if index >= 0 {
					end = .tail_call
					origin := if ctx.declared_returning(0, slot) {
						u64(0)
					} else {
						cursor.argument_noreturn(img, index)
					}
					f.calls << Call{ caller: f.address, address: address, slot: slot, name: img.imports[index].name.clone(), indirect: true, tail: true, import_index: index, argument_origin: origin, noreturn: ctx.call_noreturn(0, slot, origin) }
				} else if slot != 0 {
					if target := exact_pointer(img, slot, slot in img.guard_slots) {
						successors << target
						w.leaders[target] = true
						if foreign_boundary(ctx, f.address, target, candidate) {
							end = .tail_call
							f.calls << Call{ caller: f.address, address: address, target: target, name: import_name(img, target, 0), tail: true, import_index: import_index(img, target, 0) }
						} else {
							end = .jump
						}
					} else {
						end = .indirect_jump
					}
				} else {
					end = .indirect_jump
				}
			} else if instruction.flow == .ret {
				end = .ret
			} else if instruction.flow == .trap {
				end = .trap
			} else if instruction.flow == .stop {
				end = .invalid
				f.unknown_flow = true
			} else {
				successors << next
			}
			w.ends[address] = end
			w.successors[address] = successors.clone()
			if end == .fallthrough && successors.len == 1 {
				previous = address
				address = next
				continue
			}
			// Reverse push keeps the not-taken path first, matching the source driver.
			for target in successors {
				if !foreign_boundary(ctx, f.address, target, candidate) { w.queue << target }
			}
			break
		}
	}
}

fn build_walk_blocks(img &image.Image, ctx &DiscoveryContext, mut f Function, mut w WalkState, candidate bool) {
	f.blocks.clear()
	mut heads := w.leaders.keys()
	heads.sort()
	mut assigned := map[u64]bool{}
	for head in heads {
		if head !in w.decoded || head in assigned { continue }
		mut block := Block{ address: head }
		mut address := head
		for (address in w.decoded && address !in assigned) {
			id := w.decoded[address]
			assigned[address] = true
			block.instructions << id
			block.end_address = f.instructions[id].next_address()
			block.end = w.ends[address]
			successors := w.successors[address].clone()
			if block.end == .fallthrough && successors.len == 1 && successors[0] !in w.leaders && successors[0] in w.decoded {
				address = successors[0]
				continue
			}
			for i, target in successors {
				block.edges << Edge{
					target: target
					kind:   if block.end == .branch {
						if i == 0 { 'taken' } else { 'not-taken' }
					} else if block.end == .indirect_jump {
						'table'
					} else {
						'jump'
					}
				}
				if target !in w.decoded && !foreign_boundary(ctx, f.address, target, candidate) {
					block.dangling = true
					message := '0x${address:x}: jump into the middle of an instruction or to undecodable bytes at 0x${target:x}'
					if message !in f.diagnostics { f.diagnostics << message }
					if block.end in [.fallthrough, .branch] { block.unknown_flow = true }
				}
			}
			if address in w.tables { block.table = w.tables[address] }
			if forced := ctx.target_overrides[address] {
				if forced.kind == .jump {
					block.override_targets = true
					block.targets_complete = forced.complete
					kind := '${if forced.complete { 'exhaustive' } else { 'partial' }} indirect jump targets'
					block.assertion = assertion_text(&kind, address, &forced.by, &forced.note)
				}
			}
			if block.end == .trap { block.trap_returns = trap_returns(&f.instructions[id]) }
			if block.end == .jump && block.dangling {
				block.end = .tail_call
				if successors.len > 0 { append_tail(img, mut f, address, successors[0], 0, false) }
			}
			if block.dangling { f.dangling = true }
			if block.unknown_flow { f.unknown_flow = true }
			break
		}
		f.blocks << block
	}
}

fn same_proof(proof &JumpProof, table &JumpTable) bool {
	return proof.kind == .table && proof.table.address == table.address && proof.table.load == table.load && proof.table.encoding == table.encoding && proof.table.bound_proven == table.bound_proven && proof.table.targets == table.targets
}

fn recover_function(img &image.Image, ctx &DiscoveryContext, entry u64, name &string, source &string, options &Options, candidate bool, budget int) Function {
	mut f := Function{
		address: entry
		name:    if name.len > 0 {
			name.clone()
		} else {
			'sub_${entry:x}'
		}
		source:  source.clone()
	}
	recover_into(img, ctx, options, candidate, budget, mut f)
	return f
}

fn recover_into(img &image.Image, ctx &DiscoveryContext, options &Options, candidate bool, budget int, mut f Function) {
	mut forced := map[u64]JumpProof{}
	for attempt in 0 .. 5 {
		f.instructions.clear()
		f.blocks.clear()
		f.calls.clear()
		f.references.clear()
		f.diagnostics.clear()
		f.tables.clear()
		f.blocked.clear()
		f.size = 0
		f.invalid = false
		f.unknown_flow = false
		f.dangling = false
		f.suspicious = false
		mut w := WalkState{
			queue:   [f.address]
			leaders: {
				f.address: true
			}
		}
		walk_targets(img, ctx, options, mut f, mut w, candidate, budget)
		mut constants := map[u64]u64{}
		for {
			build_walk_blocks(img, ctx, mut f, mut w, candidate)
			if attempt == 4 || w.cutoff || (candidate && w.failed) { break }
			mut progress := false
			for bi in 0 .. f.blocks.len {
				if f.blocks[bi].end != .indirect_jump || f.blocks[bi].table >= 0 || f.blocks[bi].override_targets {
					continue
				}
				jump := f.instructions[f.blocks[bi].instructions.last()].address
				proof := if jump in forced {
					forced[jump].clone()
				} else {
					prove_jump(img, ctx, &f, bi, candidate, options.unproven_tables)
				}
				for target in proof.blocked { if target !in f.blocked { f.blocked << target } }
				if proof.kind == .table {
					w.tables[jump] = f.tables.len
					w.successors[jump] = proof.table.targets.clone()
					for target in proof.table.targets {
						w.leaders[target] = true
						w.queue << target
					}
					f.tables << proof.table.clone()
					progress = true
				} else if proof.kind == .constant {
					constants[jump] = proof.target
					w.successors[jump] = [proof.target]
					w.leaders[proof.target] = true
					if foreign_boundary(ctx, f.address, proof.target, candidate) {
						w.ends[jump] = .tail_call
						append_tail(img, mut f, jump, proof.target, 0, false)
					} else {
						w.ends[jump] = .jump
						w.queue << proof.target
					}
					progress = true
				} else {
					w.pointers[jump] = proof.pointer
				}
			}
			if !progress { break }
			walk_targets(img, ctx, options, mut f, mut w, candidate, budget)
		}
		build_walk_blocks(img, ctx, mut f, mut w, candidate)
		mut stable := true
		if attempt < 4 && !w.cutoff && !(candidate && w.failed) {
			for table in f.tables {
				if table.asserted { continue }
				mut block_index := -1
				for bi, b in f.blocks {
					if b.address <= table.jump && table.jump < b.end_address { block_index = bi }
				}
				if block_index < 0 { continue }
				mut proof := prove_jump(img, ctx, &f, block_index, candidate, options.unproven_tables)
				for target in table.targets {
					if _ := f.block_at(target) {} else { proof = JumpProof{ table_like: true } }
				}
				if !same_proof(&proof, &table) {
					forced[table.jump] = proof
					stable = false
				}
			}
			for jump, target in constants {
				for bi, b in f.blocks {
					if jump < b.address || jump >= b.end_address { continue }
					proof := prove_jump(img, ctx, &f, bi, candidate, options.unproven_tables)
					if proof.kind != .constant || proof.target != target {
						forced[jump] = proof
						stable = false
					}
				}
			}
		}
		if !stable { continue }
		f.tables_off = attempt == 4
		if f.tables_off {
			f.diagnostics << 'jump tables abandoned: proofs kept failing final-graph validation'
		}
		finish_exploration(img, ctx, mut f, &w, candidate)
		break
	}
}
