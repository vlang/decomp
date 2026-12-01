// SPDX-License-Identifier: MIT
module arm64

import x86

struct AddressValue {
	known bool
	value u64
	page  bool
}

// AddressTracker proves low-12 relocation partners within straight-line code.
// Callers reset it at basic-block entries; calls, gaps, unknown instructions,
// register writes, and narrowing operations also discard affected facts.
pub struct AddressTracker {
mut:
	registers [31]AddressValue
	next      u64
}

pub struct AddressRelocation {
pub:
	mask       u32
	operand    int = -1
	has_target bool
	target     u64
	size       int
	page       bool
}

pub fn (mut state AddressTracker) reset() {
	state.registers = [31]AddressValue{}
	state.next = 0
}

fn address_register(reg x86.Register) int {
	index := reg.root() - x86.arm_x0
	return if reg.width() == 64 && index >= 0 && index < 31 { index } else { -1 }
}

fn (state &AddressTracker) value(reg x86.Register) AddressValue {
	index := address_register(reg)
	return if index >= 0 { state.registers[index] } else { AddressValue{} }
}

pub fn (mut state AddressTracker) observe(ins &x86.Instruction) AddressRelocation {
	if state.next != ins.address { state.reset() }
	if !ins.is_arm64 || ins.arm_unknown || ins.length != 4 || ins.flow != .next {
		state.reset()
		return AddressRelocation{}
	}
	state.next = ins.address + 4
	mut result := AddressRelocation{}
	mut assigned := AddressValue{}
	destination := if ins.operands.len > 0 && ins.operands[0].kind == .reg && ins.operands[0].write {
		address_register(ins.operands[0].reg)
	} else {
		-1
	}
	if ins.mnemonic in ['adr', 'adrp'] && destination >= 0 && ins.operands.len == 2 && ins.operands[1].kind == .imm {
		assigned = AddressValue{ known: true, value: ins.operands[1].immediate, page: ins.mnemonic == 'adrp' }
		result = AddressRelocation{ mask: 0x60ffffe0, operand: 1, has_target: true, target: assigned.value, page: assigned.page }
	} else if ins.mnemonic in ['add', 'sub'] && destination >= 0 && ins.operands.len == 3 && ins.operands[1].kind == .reg && ins.operands[2].kind == .imm {
		base := state.value(ins.operands[1].reg)
		if base.known {
			amount := ins.operands[2].immediate
			value := if ins.mnemonic == 'add' { base.value + amount } else { base.value - amount }
			// Only the first unshifted ADD to an ADRP page is a low-12
			// partner. Later field offsets and ordinary arithmetic stay significant.
			partner := base.page && ins.mnemonic == 'add' && ins.word & 0x7fc00000 == 0x11000000
			assigned = AddressValue{ known: true, value: value, page: base.page && !partner && value & 4095 == 0 }
			result = AddressRelocation{
				mask:       if partner { u32(0x003ffc00) } else { u32(0) }
				operand:    if partner {
					2
				} else {
					-1
				}
				has_target: true
				target:     value
				page:       assigned.page
			}
		}
	} else if ins.mnemonic == 'mov' && destination >= 0 && ins.operands.len == 2 && ins.operands[1].kind == .reg {
		assigned = state.value(ins.operands[1].reg)
	} else if ins.mnemonic == 'orr' && destination >= 0 && ins.operands.len == 3 && ins.operands[1].reg == .xzr && ins.operands[2].kind == .reg && ins.operands[2].shift == 0 && ins.operands[2].shift_kind in [
		.none,
		.lsl,
	] && ins.operands[2].extend == .none {
		assigned = state.value(ins.operands[2].reg)
	}
	for index, operand in ins.operands {
		if operand.kind != .memory { continue }
		mem := operand.mem
		if mem.has_absolute {
			result = AddressRelocation{ mask: 0x00ffffe0, operand: index, has_target: true, target: mem.absolute, size: operand.width / 8 }
			continue
		}
		base := state.value(mem.base)
		if !base.known || mem.index != .none { continue }
		address := base.value + if mem.post_index { u64(0) } else { u64(mem.displacement) }
		partner := base.page && !mem.writeback && ins.word & 0x3b000000 == 0x39000000
		result = AddressRelocation{
			mask:       if partner { u32(0x003ffc00) } else { u32(0) }
			operand:    if partner {
				index
			} else {
				-1
			}
			has_target: true
			target:     address
			size:       operand.width / 8
		}
	}
	for index in 0 .. 31 {
		if ins.write_regs.contains(x86.arm_x0 + index) { state.registers[index] = AddressValue{} }
	}
	if destination >= 0 { state.registers[destination] = assigned }
	return result
}
