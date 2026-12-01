// SPDX-License-Identifier: MIT
module arm64

import x86

// semantic_opcode preserves opcode, condition, vector arrangement, and unknown
// encoding bits while removing immediate fields used by PC-relative and low-12
// address relocations. It supplements operand fingerprints; callers still decide
// whether non-relocated ordinary immediates are significant to their format.
pub fn semantic_opcode(ins &x86.Instruction) u32 {
	word := ins.word
	if word & 0x7c000000 == 0x14000000 { return word & 0xfc000000 }
	if word & 0xff000010 == 0x54000000 || word & 0x7e000000 == 0x34000000 || word & 0x3b000000 == 0x18000000 {
		return word & ~u32(0x00ffffe0)
	}
	if word & 0x7e000000 == 0x36000000 { return word & ~u32(0x0007ffe0) }
	if word & 0x1f000000 == 0x10000000 { return word & ~u32(0x60ffffe0) }
	// ADD (immediate, without flags, unshifted) is the low-12 partner of ADRP.
	if word & 0x7fc00000 == 0x11000000 || word & 0x3b000000 == 0x39000000 {
		return word & ~u32(0x003ffc00)
	}
	return word
}
