// vtest vflags: -ownership
// These words were independently assembled by LLVM 19 llvm-mc +lse.
module arm64

import x86

fn test_scalar_lse_widths_orderings_and_register_dependencies() {
	words := [u32(0xb8210062), 0xb8a10062, 0xb8610062, 0xb8e10062, 0x38210062, 0x78210062, 0xf8210062,
		0xf8e11062, 0xb8212062, 0xb8213062, 0xb8214062, 0xb8215062, 0xb8216062, 0xb8217062, 0xf8218062,
		0x88a17c62, 0x88e17c62, 0x88a1fc62, 0x88e1fc62, 0x08a17c62, 0x48a17c62, 0xc8a17c62]
	names := ['ldadd', 'ldadda', 'ldaddl', 'ldaddal', 'ldaddb', 'ldaddh', 'ldadd', 'ldclral', 'ldeor',
		'ldset', 'ldsmax', 'ldsmin', 'ldumax', 'ldumin', 'swp', 'cas', 'casa', 'casl', 'casal',
		'casb', 'cash', 'cas']
	for index, word in words {
		ins := decode_word(word, 0x1000)!
		assert ins.mnemonic == names[index] && !ins.arm_unknown
		assert ins.visible_count == 3 && ins.reads_memory && ins.writes_memory && !ins.sets_flags
		bits := 8 << (word >> 30)
		assert ins.operands[2].width == bits
		assert ins.operands[2].mem.base == .x3
		assert ins.read_regs.contains(x86.arm_x0 + 1) && ins.read_regs.contains(x86.arm_x0 + 3)
		assert ins.write_regs.roots() == [x86.arm_x0 + if index >= 15 { 1 } else { 2 }]
		assert ins.read_regs.contains(x86.arm_x0 + 2) == (index >= 15)
	}
}

fn test_exclusive_dependencies_decode_without_inventing_reservation_state() {
	words := [u32(0x885f7c41), 0xc85ffc41, 0x085f7c41, 0x485ffc41, 0x88037c41, 0xc803fc41, 0x08037c41,
		0x4803fc41, 0xd5033f5f, 0xd503325f]
	names := ['ldxr', 'ldaxr', 'ldxrb', 'ldaxrh', 'stxr', 'stlxr', 'stxrb', 'stlxrh', 'clrex',
		'clrex']
	for index, word in words {
		ins := decode_word(word, 0x1000)!
		assert ins.mnemonic == names[index] && !ins.arm_unknown
		if index < 4 {
			assert ins.read_regs.roots() == [x86.arm_x0 + 2]
			assert ins.write_regs.roots() == [x86.arm_x0 + 1]
			assert ins.reads_memory && !ins.writes_memory
		} else if index < 8 {
			assert ins.read_regs.roots() == [x86.arm_x0 + 1, x86.arm_x0 + 2]
			assert ins.write_regs.roots() == [x86.arm_x0 + 3]
			assert ins.reads_memory && ins.writes_memory
		} else {
			assert ins.read_regs.is_empty() && ins.write_regs.is_empty()
			assert ins.visible_count == index - 8
		}
	}
	// LDXP/STXP/CASP and constrained-unpredictable status overlap remain unknown.
	for word in [u32(0xc87f0440), 0xc8200440, 0x48207c82, 0x88017c41] {
		assert decode_word(word, 0x1000)!.arm_unknown
	}
}
