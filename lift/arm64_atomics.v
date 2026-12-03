// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn lift_arm64_atomics(mut f ir.Function, block int, ins &x86.Instruction) bool {
	w := ins.word
	cas := w & 0x3fa07c00 == 0x08a07c00
	rmw := w & 0x3f200c00 == 0x38200000 && (w >> 12) & 15 <= 8
	if !cas && !rmw { return false }
	if ins.operands.len != 3 || ins.operands[2].kind != .memory { return false }
	bits := ins.operands[2].width
	if bits !in [8, 16, 32, 64] { return false }
	pointer, _ := arm64_memory_address(mut f, block, &ins.operands[2], ins.address)
	op := if cas { u64(9) } else { u64((w >> 12) & 15) }
	// Rt=ZR suppresses acquire for load-op aliases and CAS. Arm erratum D23772
	// explicitly applies the latter rule to CAS/CASB/CASH using Rt, not Rs:
	// https://documentation-service.arm.com/static/686bf0c446dc1e49e34b8121#page=83
	acquire := (if cas { w & 0x00400000 != 0 } else { w & 0x00800000 != 0 }) && w & 31 != 31
	release := if cas { w & 0x8000 != 0 } else { w & 0x00400000 != 0 }
	order := u64(int(acquire) | (int(release) << 1))
	value := arm64_read_operand(mut f, block, &ins.operands[if cas { 1 } else { 0 }], bits, ins.address)
	expected := if cas {
		arm64_read_operand(mut f, block, &ins.operands[0], bits, ins.address)
	} else {
		constant(mut f, block, 0, bits, ins.address)
	}
	args := [pointer, constant(mut f, block, op, 64, ins.address),
		constant(mut f, block, u64(bits), 64, ins.address),
		constant(mut f, block, order, 64, ins.address), value, expected]
	result := emit_intrinsic(mut f, block, 'arm64_atomic_rmw', args, [bits], false, ins.address)
	arm64_write_register(mut f, block, ins.operands[if cas { 0 } else { 1 }].reg, result[0], ins.address)
	return true
}
