// vtest vflags: -ownership
module arm64

import x86

fn test_clang_vector_copy_widen_and_reduction_encodings() {
	for word, expected in {
		u32(0x5e180422): 'dup d2, v1.d[1]'
		0x6f08a654:      'ushll2 v20.8h, v18.16b, #0x0'
		0x2f08a652:      'ushll v18.8h, v18.8b, #0x0'
		0x2f10a696:      'ushll v22.4s, v20.4h, #0x0'
		0x4eb1b800:      'addv s0, v0.4s'
	} {
		ins := decode_word(word, 0x1000)!
		assert !ins.arm_unknown
		assert ins.text == expected
		root := ins.operands[0].reg.root()
		assert ins.write_regs.contains(root) && ins.write_regs.contains(root + 1)
		assert ins.write_regs.roots().len == 2
		assert !ins.reads_memory && !ins.writes_memory
		assert !ins.write_regs.contains(x86.arm_n)
	}
	// Reserved element sizes and the nonexistent 2S horizontal reduction must
	// remain unknown instead of aliasing the supported integer forms.
	for word in [u32(0x5e000420), 0x5e100420, 0x2f40a420, 0x6f40a420, 0x0eb1b820, 0x4ef1b820] {
		assert decode_word(word, 0x1000)!.arm_unknown
	}
}

fn test_sha3_eor3_encoding_sources_and_fixed_bits() {
	// Independent LLVM -mattr=+sha3 encodings, including the Clang Mach-O case.
	for word, expected in {
		u32(0xce001060): 'eor3 v0.16b, v3.16b, v0.16b, v4.16b'
		0xce020c20:      'eor3 v0.16b, v1.16b, v2.16b, v3.16b'
		0xce1d73df:      'eor3 v31.16b, v30.16b, v29.16b, v28.16b'
	} {
		ins := decode_word(word, 0x1000)!
		assert !ins.arm_unknown && ins.text == expected
		assert ins.visible_count == 4
		assert ins.write_regs.roots().len == 2
		assert ins.read_regs.roots().len == 6
		for operand in ins.operands[1..] {
			assert operand.width == 128 && operand.read && !operand.write
			assert ins.read_regs.contains(operand.reg.root())
			assert ins.read_regs.contains(operand.reg.root() + 1)
		}
		assert !ins.reads_memory && !ins.writes_memory && !ins.sets_flags
		assert !ins.write_regs.contains(x86.arm_fpsr)
	}
	// Some neighbors are allocated instructions, so reject their interpretation
	// as EOR3 without assuming every neighboring encoding is unallocated.
	for bit in 0 .. 32 {
		if u32(0xffe08000) & (u32(1) << bit) == 0 { continue }
		ins := decode_word(u32(0xce020c20) ^ (u32(1) << bit), 0x1000)!
		assert ins.mnemonic != 'eor3'
	}
}
