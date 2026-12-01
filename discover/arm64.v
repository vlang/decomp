// SPDX-License-Identifier: MIT
// Architecture-specific evidence; the staged discovery engine is shared.
module discover

import x86

fn arm64_index(reg x86.Register) int {
	root := reg.root() - 134
	return if root >= 0 && root < 31 { root } else { -1 }
}

fn arm64_stack_op(ins &x86.Instruction) ?StackOp {
	if ins.arm_unknown { return StackOp{ kind: .lost } }
	if ins.flow != .next { return none }
	word := ins.word
	// ADD/SUB (immediate), including MOV x29,sp and MOV sp,x29 aliases.
	if word & 0x9f000000 == 0x91000000 && word & 0x20000000 == 0 {
		dst := word & 31
		src := (word >> 5) & 31
		amount := i32((word >> 10) & 0xfff) << int((word >> 22) & 1) * 12
		delta := if word & 0x40000000 != 0 { -amount } else { amount }
		if dst == 31 && src == 31 { return StackOp{ kind: .grow, n: -delta } }
		if dst == 29 && src == 31 { return StackOp{ kind: .set_frame, n: delta } }
		if dst == 31 && src == 29 { return StackOp{ kind: .from_frame, n: delta } }
	}
	for operand in ins.operands {
		if operand.kind == .memory && operand.mem.base == .arm_sp && operand.mem.writeback {
			delta := operand.mem.displacement
			if delta > -2147483648 && delta <= 2147483647 {
				return StackOp{
					kind: if ins.write_regs.contains(163) {
						StackKind.pop_frame
					} else {
						StackKind.grow
					}
					n:    i32(-delta)
				}
			}
			return StackOp{ kind: .lost }
		}
	}
	if ins.write_regs.contains(165) { return StackOp{ kind: .lost } }
	if ins.write_regs.contains(163) { return StackOp{ kind: .clobber_frame } }
	return none
}

fn (mut c CursorFacts) observe_arm64(ins &x86.Instruction) {
	c.call_slot = 0
	c.call_target = 0
	c.arm_reference = 0
	c.arm_reference_width = 0
	c.arm_reference_kind = 0
	if ins.arm_unknown {
		c.arm_values = [31]TrackedConstant{}
		c.arm_slots = [31]u64{}
		return
	}
	if ins.flow in [.indirect_call, .indirect_jump] && ins.visible_count > 0 {
		index := arm64_index(ins.operands[0].reg)
		if index >= 0 {
			c.call_slot = c.arm_slots[index]
			if c.arm_values[index].known { c.call_target = c.arm_values[index].value }
		}
	}
	if ins.flow != .next { return }
	mut value := TrackedConstant{}
	dst := if ins.visible_count > 0 && ins.operands[0].kind == .reg {
		arm64_index(ins.operands[0].reg)
	} else {
		-1
	}
	if ins.mnemonic in ['adr', 'adrp'] && ins.visible_count == 2 && ins.operands[1].kind == .imm {
		value = TrackedConstant{ known: true, value: ins.operands[1].immediate, origin: ins.address }
		c.arm_reference = value.value
		c.arm_reference_kind = 1
		c.arm_reference_width = 64
	} else if ins.mnemonic in ['mov', 'movz', 'movn'] && ins.visible_count >= 2 {
		op := ins.operands[1]
		if op.kind == .imm {
			value = TrackedConstant{ known: true, value: op.immediate << op.shift, origin: ins.address }
			if ins.mnemonic == 'movn' {
				value = TrackedConstant{ known: true, value: ~value.value, origin: ins.address }
			}
		} else if op.kind == .reg {
			index := arm64_index(op.reg)
			if index >= 0 { value = c.arm_values[index] }
			if op.reg in [.xzr, .wzr] {
				value = TrackedConstant{ known: true, origin: ins.address }
			}
		}
	} else if ins.mnemonic == 'movk' && dst >= 0 && ins.visible_count >= 2 && c.arm_values[dst].known {
		op := ins.operands[1]
		mask := u64(0xffff) << op.shift
		value = TrackedConstant{ known: true, value: (c.arm_values[dst].value & ~mask) | ((op.immediate << op.shift) & mask), origin: ins.address }
	} else if ins.mnemonic in ['add', 'sub'] && ins.visible_count >= 3 && ins.operands[1].kind == .reg && ins.operands[2].kind == .imm {
		index := arm64_index(ins.operands[1].reg)
		if index >= 0 && c.arm_values[index].known {
			amount := ins.operands[2].immediate << ins.operands[2].shift
			base := c.arm_values[index].value
			value = TrackedConstant{
				known:  true
				value:  if ins.mnemonic == 'add' {
					base + amount
				} else {
					base - amount
				}
				origin: ins.address
			}
			c.arm_reference = value.value
			c.arm_reference_kind = 1
			c.arm_reference_width = 64
		}
	}
	mut loaded_slot := u64(0)
	for op in ins.operands {
		if op.kind != .memory { continue }
		mut address := u64(0)
		mut known := false
		if op.mem.has_absolute {
			address = op.mem.absolute
			known = true
		} else {
			base := arm64_index(op.mem.base)
			if base >= 0 && c.arm_values[base].known && op.mem.index == .none {
				address = c.arm_values[base].value + if op.mem.post_index {
					u64(0)
				} else {
					u64(op.mem.displacement)
				}
				known = true
			}
		}
		if known {
			c.arm_reference = address
			c.arm_reference_width = op.width
			c.arm_reference_kind = if op.write { 3 } else { 2 }
			if op.read && ins.mnemonic in ['ldr', 'ldur'] && dst >= 0 && ins.operands[0].width == 64 {
				loaded_slot = address
			}
		}
	}
	for index in 0 .. 31 {
		if ins.write_regs.contains(134 + index) {
			c.arm_values[index] = TrackedConstant{}
			c.arm_slots[index] = 0
		}
	}
	if dst >= 0 && ins.operands[0].write {
		if value.known && ins.operands[0].width == 32 {
			value = TrackedConstant{ known: true, value: value.value & 0xffffffff, origin: value.origin }
		}
		c.arm_values[dst] = value
		c.arm_slots[dst] = loaded_slot
	}
}
