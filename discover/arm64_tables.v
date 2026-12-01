// SPDX-License-Identifier: MIT
// Bounded AArch64 jump tables: unsigned guards, absolute pointers and signed
// or unsigned relative entries. A failed entry invalidates a proven table.
module discover

import image
import x86

enum ArmTableKind {
	unknown
	constant
	selector
	load
}

struct ArmTableValue {
	kind       ArmTableKind
	value      u64
	identity   int = -1
	bits       int = 64
	bound      bool
	max        u64
	table      u64
	index_bits int
	size       int
	signed     bool
	shift      int
	base       u64
	load       u64
}

struct ArmTableGuard {
	valid bool
	bits  int
	max   u64
}

struct ArmTableState {
mut:
	regs        [31]ArmTableValue
	guards      [31]ArmTableGuard
	compare     ArmTableValue
	limit       u64
	has_compare bool
}

fn arm64_table_state() ArmTableState {
	mut state := ArmTableState{}
	for i in 0 .. 31 { state.regs[i] = ArmTableValue{ kind: .selector, identity: i } }
	return state
}

fn (s &ArmTableState) operand(op &x86.Operand) ArmTableValue {
	if op.kind == .imm {
		return ArmTableValue{ kind: .constant, value: op.immediate << op.shift, bits: op.width }
	}
	if op.kind != .reg { return ArmTableValue{} }
	if op.reg in [.xzr, .wzr] { return ArmTableValue{ kind: .constant, bits: op.width } }
	index := arm64_index(op.reg)
	if index < 0 { return ArmTableValue{} }
	mut value := s.regs[index]
	if op.width == 32 {
		if value.kind == .load && value.bits > 32 { return ArmTableValue{} }
		if value.kind == .constant {
			value = ArmTableValue{ ...value, value: value.value & 0xffffffff, bits: 32 }
		}
		if value.kind == .selector { value = ArmTableValue{ ...value, bits: 32 } }
	}
	if op.extend !in [.none, .uxtw, .sxtw, .uxtx, .sxtx] { return ArmTableValue{} }
	if op.extend in [.uxtw, .sxtw] {
		if value.kind == .selector { value = ArmTableValue{ ...value, bits: 32 } }
		if value.kind == .constant {
			value = ArmTableValue{
				...value
				value: if op.extend == .sxtw {
					u64(i64(i32(u32(value.value))))
				} else {
					value.value & 0xffffffff
				}
				bits:  64
			}
		}
		if value.kind == .load {
			if value.bits > 32 { return ArmTableValue{} }
			if op.extend == .sxtw && value.size == 4 {
				value = ArmTableValue{ ...value, signed: true, bits: 64 }
			}
		}
	}
	if op.shift > 0 {
		if op.shift_kind !in [.none, .lsl] { return ArmTableValue{} }
		if value.kind == .constant {
			value = ArmTableValue{ ...value, value: value.value << op.shift }
		}
		if value.kind == .load {
			value = ArmTableValue{ ...value, shift: value.shift + op.shift }
		}
		if value.kind == .selector { return ArmTableValue{} }
	}
	return value
}

fn (mut s ArmTableState) guard(ins &x86.Instruction, taken bool) {
	if !s.has_compare || s.compare.kind != .selector || s.compare.identity < 0 { return }
	if ins.word & 0xff000010 != 0x54000000 { return }
	condition := ins.word & 15
	inclusive := (condition == 8 && !taken) || (condition == 9 && taken)
	exclusive := (condition == 2 && !taken) || (condition == 3 && taken)
	if !inclusive && !exclusive { return }
	if exclusive && s.limit == 0 { return }
	maximum := if exclusive { s.limit - 1 } else { s.limit }
	if maximum > 4095 { return }
	s.guards[s.compare.identity] = ArmTableGuard{ valid: true, bits: s.compare.bits, max: maximum }
}

fn (mut s ArmTableState) step(ins &x86.Instruction) {
	if ins.arm_unknown {
		s.regs = [31]ArmTableValue{}
		s.has_compare = false
		return
	}
	if ins.flow in [.call, .indirect_call] {
		for i in 0 .. 19 { s.regs[i] = ArmTableValue{} }
		s.regs[30] = ArmTableValue{}
		s.has_compare = false
		return
	}
	if ins.word & 0x7f00001f == 0x7100001f && ins.visible_count >= 3 {
		s.compare = s.operand(&ins.operands[1])
		s.limit = ins.operands[2].immediate
		s.has_compare = true
	} else if ins.sets_flags || ins.write_regs.contains(167) {
		s.has_compare = false
	}
	if ins.visible_count == 0 || ins.operands[0].kind != .reg {
		for reg in 0 .. 31 {
			if ins.write_regs.contains(134 + reg) { s.regs[reg] = ArmTableValue{} }
		}
		return
	}
	dst := arm64_index(ins.operands[0].reg)
	if dst < 0 || !ins.operands[0].write {
		for reg in 0 .. 31 {
			if ins.write_regs.contains(134 + reg) { s.regs[reg] = ArmTableValue{} }
		}
		return
	}
	mut result := ArmTableValue{}
	if ins.mnemonic in ['adr', 'adrp', 'mov', 'movz', 'movn'] && ins.visible_count >= 2 {
		result = s.operand(&ins.operands[1])
		if ins.mnemonic == 'movn' && result.kind == .constant {
			result = ArmTableValue{ ...result, value: ~result.value }
		}
	} else if ins.mnemonic in ['add', 'sub'] && ins.visible_count >= 3 {
		a := s.operand(&ins.operands[1])
		b := s.operand(&ins.operands[2])
		if a.kind == .constant && b.kind == .constant {
			result = ArmTableValue{
				kind:  .constant
				value: if ins.mnemonic == 'add' {
					a.value + b.value
				} else {
					a.value - b.value
				}
			}
		} else if ins.mnemonic == 'add' {
			if a.kind == .constant && b.kind == .load {
				result = ArmTableValue{ ...b, base: b.base + a.value }
			}
			if a.kind == .load && b.kind == .constant {
				result = ArmTableValue{ ...a, base: a.base + b.value }
			}
			if a.kind == .selector && b.kind == .constant && b.value == 0 { result = a }
		}
	} else if ins.mnemonic == 'orr' && ins.visible_count >= 3 && ins.operands[1].reg in [
		.xzr,
		.wzr,
	] {
		result = s.operand(&ins.operands[2])
	} else if ins.mnemonic == 'and' && ins.visible_count >= 3 && ins.operands[2].kind == .imm {
		a := s.operand(&ins.operands[1])
		mask := ins.operands[2].immediate
		if a.kind == .selector && mask <= 4095 && mask & (mask + 1) == 0 {
			result = ArmTableValue{ ...a, bound: true, max: mask, bits: ins.operands[0].width }
		}
	} else if ins.mnemonic in ['ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh', 'ldrsw', 'ldur', 'ldurb',
		'ldurh', 'ldursb', 'ldursh', 'ldursw'] && ins.visible_count >= 2 {
		op := &ins.operands[1]
		if op.kind == .memory && !op.mem.writeback {
			base_index := arm64_index(op.mem.base)
			index := arm64_index(op.mem.index)
			base := if op.mem.has_absolute {
				ArmTableValue{ kind: .constant, value: op.mem.absolute }
			} else if base_index >= 0 {
				s.regs[base_index]
			} else {
				ArmTableValue{}
			}
			if base.kind == .constant && index >= 0 {
				mut selector := s.regs[index]
				// Register-offset addressing encodes its extension and scale in
				// the instruction. A W selector cannot bound unknown high X bits.
				option := (ins.word >> 13) & 7
				if option in [u32(2), 6] { selector = ArmTableValue{ ...selector, bits: 32 } }
				size := op.width / 8
				scale := if ins.word & 0x1000 != 0 { size } else { 1 }
				if selector.kind == .selector && size in [1, 2, 4, 8] && scale == size {
					result = ArmTableValue{ kind: .load, table: base.value + u64(op.mem.displacement), identity: selector.identity, index_bits: selector.bits, bound: selector.bound, max: selector.max, size: size, signed: ins.mnemonic.contains('rs'), load: ins.address }
				}
			} else if base.kind == .constant && index < 0 {
				// An immutable literal pointer is resolved by the proof entry
				// point, using exactly the same checked image reader as x86.
				result = ArmTableValue{ kind: .load, table: base.value + u64(op.mem.displacement), size: op.width / 8, signed: ins.mnemonic.contains('rs'), load: ins.address }
			}
		}
	}
	for reg in 0 .. 31 {
		if ins.write_regs.contains(134 + reg) { s.regs[reg] = ArmTableValue{} }
	}
	if ins.operands[0].width == 32 {
		if result.kind == .constant {
			result = ArmTableValue{ ...result, value: result.value & 0xffffffff, bits: 32 }
		}
		if result.kind == .selector { result = ArmTableValue{ ...result, bits: 32 } }
		if result.kind == .load {
			result = if result.signed {
				ArmTableValue{}
			} else {
				ArmTableValue{ ...result, bits: 32 }
			}
		}
	}
	s.regs[dst] = result
}

fn arm64_prove_jump(img &image.Image, ctx &DiscoveryContext, f &Function, at int, candidate bool, unproven bool) JumpProof {
	if at < 0 || at >= f.blocks.len || f.blocks[at].instructions.len == 0 { return JumpProof{} }
	preds := predecessors(f)
	chain := table_chain(f, &preds, at)
	mut state := arm64_table_state()
	mut target := ArmTableValue{}
	mut address := u64(0)
	for ci, link in chain {
		block := &f.blocks[link.block]
		for ii, id in block.instructions {
			ins := &f.instructions[id]
			last := ii == block.instructions.len - 1
			if last && ci == chain.len - 1 {
				if ins.flow != .indirect_jump || ins.visible_count == 0 { return JumpProof{} }
				target = state.operand(&ins.operands[0])
				address = ins.address
			} else if last && ins.flow == .conditional_jump {
				if link.exit != .plain { state.guard(ins, link.exit == .taken) }
			} else if !(last && ins.flow == .jump) {
				state.step(ins)
			}
		}
	}
	if target.kind == .constant { return JumpProof{ kind: .constant, target: target.value } }
	if target.kind != .load { return JumpProof{ pointer: target.kind == .selector } }
	if target.identity < 0 && target.size == 8 {
		pointer := exact_pointer(img, target.table, false) or { return JumpProof{ pointer: true } }
		return JumpProof{ kind: .constant, target: pointer }
	}
	mut unresolved := JumpProof{ table_like: true }
	if target.identity < 0 || target.size !in [1, 2, 4, 8] || target.shift < 0 || target.shift > 3 {
		return unresolved
	}
	guard := state.guards[target.identity]
	proven := target.bound || (guard.valid && guard.bits >= target.index_bits)
	if !proven && !unproven { return unresolved }
	maximum := if target.bound {
		target.max
	} else if proven {
		guard.max
	} else {
		u64(255)
	}
	if maximum > 4095 { return unresolved }
	encoding := EntryEncoding{ size: target.size, signed: target.signed, shift: target.shift, base: target.base }
	mut targets := []u64{}
	mut blocked := []u64{}
	for index in u64(0) .. maximum + 1 {
		raw := if target.size == 8 {
			read_table_pointer(img, target.table, index) or {
				if proven { return unresolved }
				break
			}
		} else {
			read_table_entry(img, target.table, target.size, index) or {
				if proven { return unresolved }
				break
			}
		}
		value := encoding.decode(raw)
		if value & 3 != 0 || !plausible_target(img, ctx, f, value, !proven, candidate) {
			if proven { return unresolved }
			break
		}
		targets << value
		if value != f.address && value in ctx.entries && value !in ctx.strong && value !in blocked {
			blocked << value
		}
	}
	if targets.len == 0 || (!proven && targets.len < 3) { return unresolved }
	if blocked.len > 0 {
		unresolved.blocked = blocked
		return unresolved
	}
	if u64(targets.len) > (~u64(0) - target.table) / u64(target.size) { return unresolved }
	extent_end := target.table + u64(targets.len * target.size)
	return JumpProof{ kind: .table, table: JumpTable{ jump: address, load: target.load, address: target.table, encoding: encoding, targets: targets, bound_proven: proven, extents: [CodeRange{ start: target.table, end: extent_end }] } }
}
