// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn arm64_memory_address(mut f ir.Function, block int, operand &x86.Operand, address u64) (int, int) {
	m := &operand.mem
	if m.has_absolute { return constant(mut f, block, m.absolute, 64, address), -1 }
	base := arm64_read_register(mut f, block, m.base, address)
	mut offset := constant(mut f, block, u64(m.displacement), 64, address)
	if m.index != .none {
		index := arm64_read_register(mut f, block, m.index, address)
		mut extended := arm64_extend(mut f, block, index, m.index_extend, 64, address)
		if m.index_shift > 0 {
			extended = binary(mut f, block, .shl, extended, constant(mut f, block, u64(m.index_shift), 64, address), 64, address)
		}
		offset = binary(mut f, block, .add, offset, extended, 64, address)
	}
	next := binary(mut f, block, .add, base, offset, 64, address)
	return if m.post_index { base } else { next }, if m.writeback { next } else { -1 }
}

fn lift_arm64_memory(mut f ir.Function, block int, ins &x86.Instruction) bool {
	name := &ins.mnemonic
	if *name in ['prfm', 'prfum'] { return true }
	load := *name in ['ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh', 'ldrsw', 'ldur', 'ldurb', 'ldurh',
		'ldursb', 'ldursh', 'ldursw', 'ldtr', 'ldtrb', 'ldtrh', 'ldtrsb', 'ldtrsh', 'ldtrsw', 'ldp',
		'ldpsw', 'ldnp', 'ldar', 'ldarb', 'ldarh']
	store := *name in ['str', 'strb', 'strh', 'stur', 'sturb', 'sturh', 'sttr', 'sttrb', 'sttrh',
		'stp', 'stnp', 'stlr', 'stlrb', 'stlrh']
	if !load && !store { return false }
	pair := *name in ['ldp', 'ldpsw', 'ldnp', 'stp', 'stnp']
	count := if pair { 2 } else { 1 }
	if ins.visible_count != count + 1 { return false }
	mem := &ins.operands[count]
	if mem.kind != .memory || mem.width !in [8, 16, 32, 64, 128] { return false }
	for i in 0 .. count {
		op := ins.operands[i]
		if op.kind != .reg || op.width !in [8, 16, 32, 64, 128] { return false }
		if mem.mem.writeback && mem.mem.base.root() == op.reg.root() { return false }
	}
	if pair && load && ins.operands[0].reg == ins.operands[1].reg { return false }
	signed := *name in ['ldrsb', 'ldrsh', 'ldrsw', 'ldursb', 'ldursh', 'ldursw', 'ldtrsb', 'ldtrsh',
		'ldtrsw', 'ldpsw']
	address := ins.address
	pointer, next := arm64_memory_address(mut f, block, mem, address)
	lanes := if mem.width == 128 { 2 } else { 1 }
	width := if mem.width == 128 { 64 } else { mem.width }
	// Snapshot every input/address before a destination or writeback changes it.
	mut values := []int{cap: count * lanes}
	for i in 0 .. count {
		for lane in 0 .. lanes {
			offset := i * mem.width / 8 + lane * 8
			at := if offset == 0 {
				pointer
			} else {
				binary(mut f, block, .add, pointer, constant(mut f, block, u64(offset), 64, address), 64, address)
			}
			if load {
				values << unary(mut f, block, .load, at, width, address)
			} else {
				value := if lane == 0 {
					arm64_read_register(mut f, block, ins.operands[i].reg, address)
				} else {
					read_root(mut f, block, ins.operands[i].reg.root() + lane, 64, address)
				}
				values << fit(mut f, block, value, width, false, address)
			}
		}
	}
	for i in 0 .. count {
		if load {
			if mem.width == 128 {
				for lane in 0 .. lanes {
					set_root(mut f, block, ins.operands[i].reg.root() + lane, values[i * lanes + lane], 64, address)
				}
			} else {
				value := fit(mut f, block, values[i], ins.operands[i].width, signed, address)
				arm64_write_register(mut f, block, ins.operands[i].reg, value, address)
			}
		} else {
			for lane in 0 .. lanes {
				offset := i * mem.width / 8 + lane * 8
				at := if offset == 0 {
					pointer
				} else {
					binary(mut f, block, .add, pointer, constant(mut f, block, u64(offset), 64, address), 64, address)
				}
				binary(mut f, block, .store, at, values[i * lanes + lane], width, address)
			}
		}
	}
	if next >= 0 { arm64_write_register(mut f, block, mem.mem.base, next, address) }
	return true
}
