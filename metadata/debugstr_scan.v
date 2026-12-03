// fd-names/strnames/scan.rs: conservative argument propagation over two blocks.
module metadata

import math
import discover
import image
import x86

struct SourceConvention {
	registers      [8]int
	register_count int
	first_stack    int
	clobbers       x86.RegSet
}

struct SourceState {
mut:
	regs  [x86.num_roots]SourceArg
	stack [12]SourceArg
}

struct SourcePending {
	block int
	state SourceState
}

struct SourceCallIndex {
mut:
	functions map[u64]int
	imports   map[u64]int
	thunks    map[u64]int
	callees   map[u64]SourceCallee
	counts    map[u64]u32
}

fn source_callee_key(callee SourceCallee) u64 {
	return u64(callee.index) | (u64(int(callee.kind)) << 63)
}

fn source_add_import(address u64, index int, mut imports map[u64]int) {
	if address == 0 { return }
	if old := imports[address] {
		if old != index { imports[address] = -1 }
		return
	}
	imports[address] = index
}

fn source_call_index(img &image.Image, program &discover.Program) SourceCallIndex {
	mut result := SourceCallIndex{}
	fill_source_call_index(img, program, mut result)
	return result
}

fn fill_source_call_index(img &image.Image, program &discover.Program, mut result SourceCallIndex) {
	for i, f in program.functions { result.functions[f.address] = i }
	for i, imp in img.imports {
		source_add_import(imp.slot, i, mut result.imports)
		source_add_import(imp.stub, i, mut result.imports)
	}
	for f in program.functions {
		if !f.import_thunk { continue }
		mut import_index := -1
		mut ambiguous := false
		for call in f.calls {
			found := result.imports[if call.slot != 0 { call.slot } else { call.target }] or { continue }
			if found < 0 {
				ambiguous = true
				break
			}
			if import_index >= 0 && import_index != found {
				ambiguous = true
				break
			}
			import_index = found
		}
		if import_index >= 0 && !ambiguous { result.thunks[f.address] = import_index }
	}
	// A real call and its possible fall-in to the next function can share one
	// instruction address. Source arguments belong to the real call. Index it
	// first so an inferred tail edge cannot replace its callee or denominator.
	mut actual_calls := map[u64]bool{}
	for f in program.functions {
		for call in f.calls {
			if !call.tail { actual_calls[call.address] = true }
		}
	}
	mut counted := map[u64]bool{}
	for f in program.functions {
		for call in f.calls {
			if call.tail && call.address in actual_calls { continue }
			callee := source_resolve_call(&result, &call) or { continue }
			result.callees[call.address] = callee
			if call.address in counted { continue }
			counted[call.address] = true
			key := source_callee_key(callee)
			result.counts[key] = (result.counts[key] or { u32(0) }) + 1
		}
	}
}

fn source_resolve_call(index &SourceCallIndex, call &discover.Call) ?SourceCallee {
	if call.slot != 0 {
		if imported := index.imports[call.slot] {
			if imported >= 0 { return SourceCallee{.import_, imported} }
			return none
		}
	}
	if call.target != 0 {
		if imported := index.imports[call.target] {
			if imported >= 0 { return SourceCallee{.import_, imported} }
			return none
		}
		if imported := index.thunks[call.target] { return SourceCallee{.import_, imported} }
		if function := index.functions[call.target] { return SourceCallee{.function, function} }
	}
	return none
}

fn source_absolute_addresses(img &image.Image) bool {
	if img.pointers.len > 0 { return false }
	for mapping in img.mappings {
		if mapping.va > u64(0xffffffff) || mapping.size > u64(0xffffffff) - mapping.va {
			return false
		}
	}
	return true
}

fn source_references_path(img &image.Image, start u64, end u64, paths &[]SourceRange, absolute bool) bool {
	if paths.len == 0 || end <= start { return false }
	if img.arch == .aarch64 { return source_arm64_references(img, start, end, paths) }
	span := img.file_span(start) or { return false }
	len := int(math.min(u64(span.size), end - start))
	for offset in 0 .. len {
		at := span.offset + offset
		if len - offset >= 7 && img.data[at] & 0xfb == 0x48 && img.data[at + 1] == 0x8d && img.data[at + 2] & 0xc7 == 5 {
			disp := u32(img.data[at + 3]) | (u32(img.data[at + 4]) << 8) | (u32(img.data[at + 5]) << 16) | (u32(img.data[at + 6]) << 24)
			target := start + u64(offset) + 7 + u64(i64(i32(disp)))
			if source_path_contains(paths, target) { return true }
		}
		if absolute && len - offset >= 4 {
			value := u32(img.data[at]) | (u32(img.data[at + 1]) << 8) | (u32(img.data[at + 2]) << 16) | (u32(img.data[at + 3]) << 24)
			if source_path_contains(paths, u64(value)) { return true }
		}
	}
	return false
}

fn source_candidates(img &image.Image, program &discover.Program, paths &[]SourceRange) []int {
	mut out := []int{}
	if paths.len == 0 { return out }
	absolute := source_absolute_addresses(img)
	for i, function in program.functions {
		if function.import_thunk { continue }
		for block in function.blocks {
			if source_references_path(img, block.address, block.end_address, paths, absolute) {
				out << i
				break
			}
		}
	}
	return out
}

fn source_walk(img &image.Image, program &discover.Program, paths &[]SourceRange, index &SourceCallIndex, candidates &[]int) []SourceSite {
	conv := if img.arch == .aarch64 {
		SourceConvention{ registers: [134, 135, 136, 137, 138, 139, 140, 141]!, register_count: 8, clobbers: class_convention(img).clobbers }
	} else if img.abi == .win64 {
		SourceConvention{ registers: [1, 2, 8, 9, 0, 0, 0, 0]!, register_count: 4, first_stack: 4, clobbers: x86.RegSet{ lo: 0x0f07 } }
	} else {
		SourceConvention{ registers: [7, 6, 2, 1, 8, 9, 0, 0]!, register_count: 6, clobbers: x86.RegSet{ lo: 0x0fc7 } }
	}
	absolute := source_absolute_addresses(img)
	mut sites := []SourceSite{}
	for c in 0 .. candidates.len {
		id := (*candidates)[c]
		f := &program.functions[id]
		if f.instructions.len > 200000 { continue }
		mut pending := []SourcePending{}
		mut mine := []SourceSite{}
		for b, block in f.blocks {
			if !source_references_path(img, block.address, block.end_address, paths, absolute) {
				continue
			}
			mut state := SourceState{}
			source_run_block(img, f, id, b, paths, index, conv, absolute, mut state, mut mine)
			if block.instructions.len == 0 { continue }
			last_index := block.instructions[block.instructions.len - 1]
			if last_index < 0 || last_index >= f.instructions.len { continue }
			last := &f.instructions[last_index]
			if last.flow in [.ret, .call, .indirect_call, .trap, .stop, .indirect_jump] { continue }
			if last.flow in [.jump, .conditional_jump] && last.has_target {
				for successor, next in f.blocks {
					if next.address == last.target {
						pending << SourcePending{successor, state}
						break
					}
				}
			}
			if last.flow != .jump && b + 1 < f.blocks.len && f.blocks[b + 1].address == block.end_address {
				pending << SourcePending{b + 1, state}
			}
		}
		pending.sort(a.block < b.block)
		for k, p in pending {
			mut duplicate := false
			mut before := k - 1
			for before >= 0 && pending[before].block == p.block {
				if pending[before].state == p.state {
					duplicate = true
					break
				}
				before--
			}
			if duplicate { continue }
			mut state := p.state
			source_run_block(img, f, id, p.block, paths, index, conv, absolute, mut state, mut mine)
		}
		mine.sort(a.address < b.address)
		for site in mine {
			mut duplicate := false
			mut before := sites.len - 1
			for before >= 0 && sites[before].function == site.function && sites[before].address == site.address {
				if sites[before] == site {
					duplicate = true
					break
				}
				before--
			}
			if !duplicate { sites << site }
		}
	}
	return sites
}

fn source_run_block(img &image.Image, f &discover.Function, function int, block int, paths &[]SourceRange, index &SourceCallIndex, conv SourceConvention, absolute bool, mut state SourceState, mut sites []SourceSite) {
	b := &f.blocks[block]
	for i, ins_index in b.instructions {
		if ins_index < 0 || ins_index >= f.instructions.len { return }
		ins := &f.instructions[ins_index]
		source_step(img, function, ins, i + 1 == b.instructions.len, paths, index, conv, absolute, mut state, mut sites)
	}
}

fn source_immediate(img &image.Image, ins &x86.Instruction, value u64, absolute bool) SourceArg {
	mut evidence := absolute
	if !evidence {
		for pointer in img.pointers {
			if pointer.slot >= ins.address && pointer.slot < ins.next_address() {
				evidence = true
				break
			}
		}
	}
	if evidence {
		if _ := img.mapping_at(value) { return SourceArg{.address, value} }
	}
	return SourceArg{.integer, value}
}

fn source_operand(img &image.Image, state &SourceState, ins &x86.Instruction, op &x86.Operand, absolute bool) SourceArg {
	if op.kind == .imm { return source_immediate(img, ins, op.immediate, absolute) }
	if op.kind != .reg || !op.reg.is_gpr() { return SourceArg{} }
	root := op.reg.root()
	if root < 0 || root >= x86.num_roots { return SourceArg{} }
	value := state.regs[root]
	if op.reg.width() == 64 { return value }
	if op.reg.width() == 32 {
		if value.kind == .integer { return SourceArg{.integer, value.value & 0xffffffff} }
		if value.kind == .address && value.value <= 0xffffffff { return value }
	}
	return SourceArg{}
}

fn source_stack_slot(memory &x86.Memory) ?int {
	if memory.base !in [.rsp, .arm_sp] || memory.index != .none || memory.writeback || memory.displacement < 0 || memory.displacement >= 96 || memory.displacement % 8 != 0 {
		return none
	}
	return int(memory.displacement / 8)
}

fn source_record(function int, ins &x86.Instruction, tail bool, paths &[]SourceRange, index &SourceCallIndex, conv SourceConvention, state &SourceState, mut sites []SourceSite) {
	callee := index.callees[ins.address] or { return }
	if callee.kind == .function && callee.index == function { return }
	mut args := [10]SourceArg{}
	mut passes_path := false
	for k in 0 .. 10 {
		if k < conv.register_count {
			args[k] = state.regs[conv.registers[k]]
		} else if !tail {
			slot := conv.first_stack + k - conv.register_count
			if slot < 12 { args[k] = state.stack[slot] }
		}
		if args[k].kind == .address && source_path_contains(paths, args[k].value) {
			passes_path = true
		}
	}
	if passes_path {
		sites << SourceSite{ function: function, address: ins.address, callee: callee, tail: tail, args: args }
	}
}

fn source_step(img &image.Image, function int, ins &x86.Instruction, last bool, paths &[]SourceRange, index &SourceCallIndex, conv SourceConvention, absolute bool, mut state SourceState, mut sites []SourceSite) {
	if ins.flow in [.call, .indirect_call] {
		source_record(function, ins, false, paths, index, conv, &state, mut sites)
		for r in 0 .. x86.num_roots { if conv.clobbers.contains(r) { state.regs[r] = SourceArg{} } }
		state.stack = [12]SourceArg{}
		return
	}
	if ins.flow in [.jump, .indirect_jump] {
		if last { source_record(function, ins, true, paths, index, conv, &state, mut sites) }
		return
	}
	if ins.is_arm64 {
		source_arm64_step(img, ins, absolute, mut state)
		return
	}
	if ins.visible_count >= 2 && ins.operands.len >= 2 {
		dst := &ins.operands[0]
		src := &ins.operands[1]
		if ins.mnemonic == 'mov' && dst.kind == .memory {
			if slot := source_stack_slot(&dst.mem) {
				value := source_operand(img, &state, ins, src, absolute)
				state.stack[slot] = if (value.kind == .integer && src.kind != .reg) || dst.width >= 32 {
					value
				} else {
					SourceArg{}
				}
				return
			}
		}
		if ins.visible_count == 2 && dst.kind == .reg && dst.reg.is_gpr() {
			d := dst.reg.root()
			if d < 0 || d >= x86.num_roots {
				source_clobber(ins, mut state)
				return
			}
			width := dst.reg.width()
			if ins.mnemonic == 'mov' && src.kind == .memory {
				mut value := SourceArg{}
				if width == 64 && src.mem.base == .rip && src.mem.has_absolute {
					for pointer in img.pointers {
						if pointer.slot == src.mem.absolute && !pointer.ifunc {
							value = SourceArg{.address, pointer.target}
							break
						}
					}
				} else if width == 64 {
					if slot := source_stack_slot(&src.mem) { value = state.stack[slot] }
				}
				state.regs[d] = value
				return
			}
			if ins.mnemonic == 'mov' && width in [32, 64] {
				value := source_operand(img, &state, ins, src, absolute)
				state.regs[d] = if width == 32 && value.kind == .integer {
					SourceArg{.integer, value.value & 0xffffffff}
				} else {
					value
				}
				return
			}
			if ins.mnemonic == 'lea' && width in [32, 64] && src.kind == .memory {
				state.regs[d] = if src.mem.base == .rip && src.mem.has_absolute {
					SourceArg{.address, src.mem.absolute}
				} else if src.mem.base == .none && src.mem.index == .none {
					source_immediate(img, ins, u64(src.mem.displacement), absolute)
				} else {
					SourceArg{}
				}
				return
			}
			if ins.mnemonic in ['xor', 'sub'] && src.kind == .reg && src.reg.root() == d && width in [
				32,
				64,
			] {
				state.regs[d] = SourceArg{.integer, 0}
				return
			}
		}
	}
	source_clobber(ins, mut state)
}

fn source_clobber(ins &x86.Instruction, mut state SourceState) {
	for root in 0 .. x86.num_roots {
		if !ins.write_regs.contains(root) { continue }
		state.regs[root] = SourceArg{}
		if root in [4, 165] { state.stack = [12]SourceArg{} }
	}
	for operand in ins.operands {
		if operand.kind != .memory || (!operand.write && !operand.conditional_write) { continue }
		if operand.mem.base in [.rsp, .arm_sp] && operand.mem.index == .none {
			disp := operand.mem.displacement
			if disp < 0 || disp >= 96 { continue }
			first := int(disp / 8)
			last := math.min(11, (int(disp) + math.max(1, operand.width / 8) - 1) / 8)
			for slot in first .. last + 1 { state.stack[slot] = SourceArg{} }
		} else if operand.mem.base != .rip {
			state.stack = [12]SourceArg{}
		}
	}
}
