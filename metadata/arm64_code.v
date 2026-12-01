// SPDX-License-Identifier: MIT
// ARM64 propagation for class and runtime-string evidence.
module metadata

import arm64
import image
import x86

fn arm64_constant_pointer(img &image.Image, address u64) ?u64 {
	if pointer := class_pointer_slot(img, address) { return pointer }
	mapping := img.mapping_at(address)?
	if mapping.writable && !mapping.relro { return none }
	return img.read_pointer(address)
}

fn class_arm64_address(mem &x86.Memory, state &ClassState, aps &[]u64) ClassValue {
	if mem.has_absolute { return ClassValue{ kind: .address, address: mem.absolute } }
	if mem.index != .none { return ClassValue{} }
	root := mem.base.root()
	if root < 0 || root >= x86.num_roots { return ClassValue{} }
	mut base := state.regs[root]
	if base.kind == .table && base.table >= 0 && base.table < aps.len {
		base = ClassValue{ kind: .address, address: (*aps)[base.table] }
	}
	return base.plus(if mem.post_index { i64(0) } else { mem.displacement })
}

fn class_arm64_store(img &image.Image, ins &x86.Instruction, operand &x86.Operand, mem &x86.Memory, block int, aps &[]u64, absolute bool, state &ClassState, mut events []ClassEvent) {
	if operand.width != 64 { return }
	value := class_value(img, ins, operand, state, aps, absolute)
	if value.kind != .table { return }
	base := class_arm64_address(mem, state, aps)
	if base.kind in [.this_, .new_] {
		events << ClassEvent{
			kind:   .store
			base:   if base.kind == .this_ {
				ClassStoreBase.this_
			} else {
				ClassStoreBase.new_
			}
			call:   base.call
			offset: base.offset
			table:  value.table
			block:  block
		}
	} else if base.kind == .unknown && mem.base.is_gpr() && mem.base !in [.arm_sp, .wsp] && mem.index == .none && mem.displacement >= -0x80000000 && mem.displacement <= 0x7fffffff {
		events << ClassEvent{ kind: .store, base: .other, offset: mem.displacement, table: value.table, block: block }
	}
}

fn class_arm64_step(img &image.Image, ins &x86.Instruction, block int, aps &[]u64, absolute bool, mut state ClassState, mut events []ClassEvent) {
	if ins.arm_unknown {
		state.regs = [x86.num_roots]ClassValue{}
		return
	}
	if ins.mnemonic in ['str', 'stur'] && ins.visible_count == 2 && ins.operands[1].kind == .memory {
		class_arm64_store(img, ins, &ins.operands[0], &ins.operands[1].mem, block, aps, absolute, &state, mut events)
	}
	if ins.mnemonic in ['stp', 'stnp'] && ins.visible_count == 3 && ins.operands[2].kind == .memory {
		mem := ins.operands[2].mem
		class_arm64_store(img, ins, &ins.operands[0], &mem, block, aps, absolute, &state, mut events)
		class_arm64_store(img, ins, &ins.operands[1], &x86.Memory{
			...mem
			displacement: if mem.post_index {
				i64(8)
			} else {
				mem.displacement + 8
			}
			post_index:   false
		}, block, aps, absolute, &state, mut events)
	}
	mut dst := -1
	mut value := ClassValue{}
	if ins.visible_count >= 2 && ins.operands[0].kind == .reg && ins.operands[0].reg.is_gpr() && ins.operands[0].write {
		dst = ins.operands[0].reg.root()
		if dst >= 0 {
			src := ins.operands[1]
			if ins.mnemonic in ['adr', 'adrp'] && src.kind == .imm {
				value = ClassValue{ kind: .address, address: src.immediate }
			} else if ins.mnemonic in ['movz', 'movn'] && src.kind == .imm {
				raw := src.immediate << src.shift
				value = ClassValue{
					kind:   .constant
					offset: i64(if ins.mnemonic == 'movn' {
						~raw
					} else {
						raw
					})
				}
			} else if ins.mnemonic == 'mov' {
				value = class_value(img, ins, &src, &state, aps, absolute)
			} else if ins.mnemonic == 'orr' && ins.visible_count == 3 && src.reg in [
				.xzr,
				.wzr,
			] && ins.operands[2].shift == 0 {
				value = class_value(img, ins, &ins.operands[2], &state, aps, absolute)
			} else if ins.mnemonic in ['add', 'sub'] && ins.visible_count == 3 && ins.operands[2].kind == .imm {
				mut base := class_value(img, ins, &src, &state, aps, absolute)
				if base.kind == .table && base.table >= 0 && base.table < aps.len {
					base = ClassValue{ kind: .address, address: (*aps)[base.table] }
				}
				amount := i64(ins.operands[2].immediate)
				if amount >= 0 {
					value = base.plus(if ins.mnemonic == 'sub' { -amount } else { amount })
				}
			} else if ins.mnemonic in ['ldr', 'ldur'] && ins.operands[0].width == 64 && src.kind == .memory {
				address := class_arm64_address(&src.mem, &state, aps)
				if address.kind == .address {
					if pointer := arm64_constant_pointer(img, address.address) {
						value = ClassValue{ kind: .address, address: pointer }
					}
				}
			}
			if ins.operands[0].width == 32 {
				value = if value.kind == .constant {
					ClassValue{ kind: .constant, offset: value.offset & 0xffffffff }
				} else {
					ClassValue{}
				}
			}
		}
	}
	for root in 0 .. x86.num_roots {
		if ins.write_regs.contains(root) { state.regs[root] = ClassValue{} }
	}
	if dst >= 0 && dst < x86.num_roots {
		if value.kind == .address {
			if t := class_table_index(aps, value.address) {
				value = ClassValue{ kind: .table, table: t }
			}
		}
		state.regs[dst] = value
		if value.kind == .table { events << ClassEvent{ kind: .ref, table: value.table } }
	}
}

fn source_arm64_references(img &image.Image, start u64, end u64, paths &[]SourceRange) bool {
	span := img.file_span(start) or { return false }
	length := int(min64(u64(span.size), end - start))
	if start & 3 != 0 { return false }
	mut state := SourceState{}
	for offset := 0; offset + 4 <= length; offset += 4 {
		ins := arm64.decode(&img.data[span.offset + offset..span.offset + offset + 4], start + u64(offset)) or { return false }
		if ins.flow in [.call, .indirect_call] {
			state = SourceState{}
			continue
		}
		source_arm64_step(img, &ins, false, mut state)
		for root in 134 .. 165 {
			value := state.regs[root]
			if value.kind == .address && source_path_contains(paths, value.value) { return true }
		}
	}
	return false
}

fn source_arm64_address(memory &x86.Memory, state &SourceState) ?u64 {
	if memory.has_absolute { return memory.absolute }
	root := memory.base.root()
	if root < 0 || root >= x86.num_roots || memory.index != .none || state.regs[root].kind != .address {
		return none
	}
	base := state.regs[root].value
	return base + if memory.post_index { u64(0) } else { u64(memory.displacement) }
}

fn source_arm64_step(img &image.Image, ins &x86.Instruction, absolute bool, mut state SourceState) {
	if ins.arm_unknown {
		source_clobber(ins, mut state)
		return
	}
	if ins.mnemonic in ['str', 'stur'] && ins.visible_count == 2 && ins.operands[1].kind == .memory && !ins.operands[1].mem.writeback {
		if slot := source_stack_slot(&ins.operands[1].mem) {
			state.stack[slot] = if ins.operands[1].width >= 32 {
				source_operand(img, &state, ins, &ins.operands[0], absolute)
			} else {
				SourceArg{}
			}
			return
		}
	}
	if ins.mnemonic in ['stp', 'stnp'] && ins.visible_count == 3 && ins.operands[2].width == 64 && !ins.operands[2].mem.writeback {
		if slot := source_stack_slot(&ins.operands[2].mem) {
			state.stack[slot] = source_operand(img, &state, ins, &ins.operands[0], absolute)
			if slot + 1 < 12 {
				state.stack[slot + 1] = source_operand(img, &state, ins, &ins.operands[1], absolute)
			}
			return
		}
	}
	mut dst := -1
	mut value := SourceArg{}
	if ins.visible_count >= 2 && ins.operands[0].kind == .reg && ins.operands[0].reg.is_gpr() && ins.operands[0].write {
		dst = ins.operands[0].reg.root()
		if dst >= 0 {
			src := ins.operands[1]
			if ins.mnemonic in ['adr', 'adrp'] && src.kind == .imm {
				value = SourceArg{.address, src.immediate}
			} else if ins.mnemonic in ['movz', 'movn'] && src.kind == .imm {
				raw := src.immediate << src.shift
				value = SourceArg{.integer, if ins.mnemonic == 'movn' { ~raw } else { raw }}
			} else if ins.mnemonic == 'movk' && src.kind == .imm && state.regs[dst].kind == .integer {
				mask := u64(0xffff) << src.shift
				value = SourceArg{.integer, (state.regs[dst].value & ~mask) | ((src.immediate << src.shift) & mask)}
			} else if ins.mnemonic == 'mov' {
				value = source_operand(img, &state, ins, &src, absolute)
			} else if ins.mnemonic == 'orr' && ins.visible_count == 3 && src.reg in [
				.xzr,
				.wzr,
			] && ins.operands[2].shift == 0 {
				value = source_operand(img, &state, ins, &ins.operands[2], absolute)
			} else if ins.mnemonic in ['add', 'sub'] && ins.visible_count == 3 && ins.operands[2].kind == .imm {
				base := source_operand(img, &state, ins, &src, absolute)
				if base.kind in [.address, .integer] {
					value = SourceArg{base.kind, if ins.mnemonic == 'add' {
						base.value + ins.operands[2].immediate
					} else {
						base.value - ins.operands[2].immediate
					}}
				}
			} else if ins.mnemonic in ['ldr', 'ldur'] && src.kind == .memory && ins.operands[0].width == 64 {
				if slot := source_stack_slot(&src.mem) { value = state.stack[slot] }
				if address := source_arm64_address(&src.mem, &state) {
					if pointer := arm64_constant_pointer(img, address) {
						value = SourceArg{.address, pointer}
					}
				}
			}
			if ins.operands[0].width == 32 {
				value = if value.kind == .integer {
					SourceArg{.integer, value.value & 0xffffffff}
				} else if value.kind == .address && value.value <= 0xffffffff {
					value
				} else {
					SourceArg{}
				}
			}
		}
	}
	source_clobber(ins, mut state)
	if dst >= 0 && dst < x86.num_roots { state.regs[dst] = value }
}
