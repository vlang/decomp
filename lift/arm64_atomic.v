// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn lift_arm64_atomic(mut f ir.Function, block int, ins &x86.Instruction) bool {
	cas := ins.word & 0x3fa07c00 == 0x08a07c00
	if !cas && ins.word & 0x3f208c00 != 0x38200000
		&& ins.word & 0x3f20fc00 != 0x38208000 {
		return false
	}
	if ins.operands.len != 3 { return false }
	mem := &ins.operands[2]
	if mem.kind != .memory || !mem.read || !mem.write { return false }
	bits := mem.width
	address := ins.address
	pointer, _ := arm64_memory_address(mut f, block, mem, address)

	// The sequential memory model uses naturally aligned atomic accesses.
	if bits > 8 {
		low := binary(mut f, block, .band, pointer, constant(mut f, block, u64(bits / 8 - 1), 64, address), 64, address)
		bad := binary(mut f, block, .ne, low, constant(mut f, block, 0, 64, address), 1, address)
		f.append(block, ir.Inst{ op: .trap_if, bits: 1, a: bad, address: address })
	}
	first := arm64_read_operand(mut f, block, &ins.operands[0], bits, address)
	old := unary(mut f, block, .load, pointer, bits, address)
	mut replacement := first
	if cas {
		next := arm64_read_operand(mut f, block, &ins.operands[1], bits, address)
		equal := binary(mut f, block, .eq, first, old, 1, address)
		// Arm allows writing the original value back on a failed comparison.
		replacement = select_value(mut f, block, equal, next, old, bits, address)
	} else {
		op := (ins.word >> 12) & 15
		if op < 8 {
			value := if op == 1 {
				unary(mut f, block, .bit_not, first, bits, address)
			} else {
				first
			}
			operation := [ir.Op.add, .band, .bxor, .bor, .smax, .smin, .umax, .umin][op]
			replacement = binary(mut f, block, operation, old, value, bits, address)
		}
	}
	binary(mut f, block, .store, pointer, replacement, bits, address)
	dst := &ins.operands[if cas { 0 } else { 1 }]
	arm64_write_register(mut f, block, dst.reg, fit(mut f, block, old, dst.width, false, address), address)
	return true
}
