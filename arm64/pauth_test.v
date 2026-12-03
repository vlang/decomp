// vtest vflags: -ownership
// Encoding bytes independently produced by LLVM 19 llvm-mc +pauth.
module arm64

import x86

fn test_pointer_authentication_decodes_implicit_operands_and_bounded_effects() {
	words := [u32(0xd503233f), 0xd503237f, 0xd503231f, 0xd503235f, 0xd50323bf, 0xd50323ff, 0xd503239f,
		0xd50323df, 0xd503211f, 0xd503215f, 0xd503219f, 0xd50321df, 0xd50320ff, 0xdac10083, 0xdac107e3,
		0xdac108c5, 0xdac10fe5, 0xdac123e7, 0xdac127e7, 0xdac12be7, 0xdac12fe7, 0xdac11083, 0xdac117e3,
		0xdac118c5, 0xdac11fe5, 0xdac133e7, 0xdac137e7, 0xdac13be7, 0xdac13fe7, 0xdac143e8, 0xdac147e8,
		0x9acb3149]
	names := ['paciasp', 'pacibsp', 'paciaz', 'pacibz', 'autiasp', 'autibsp', 'autiaz', 'autibz',
		'pacia1716', 'pacib1716', 'autia1716', 'autib1716', 'xpaclri', 'pacia', 'pacib', 'pacda',
		'pacdb', 'paciza', 'pacizb', 'pacdza', 'pacdzb', 'autia', 'autib', 'autda', 'autdb', 'autiza',
		'autizb', 'autdza', 'autdzb', 'xpaci', 'xpacd', 'pacga']
	for i, word in words {
		ins := decode_word(word, 0x1000)!
		assert ins.mnemonic == names[i] && !ins.arm_unknown
		assert !ins.reads_memory && !ins.writes_memory && !ins.sets_flags
		assert ins.write_regs.roots().len == 1
		if i < 13 {
			assert ins.visible_count == 0 && ins.text == names[i]
		}
		if i in [0, 1, 4, 5] {
			assert ins.read_regs.contains(x86.arm_sp) && ins.read_regs.contains(x86.arm_x0 + 30)
		}
		if i in [8, 9, 10, 11] {
			assert ins.read_regs.roots() == [x86.arm_x0 + 16, x86.arm_x0 + 17]
			assert ins.write_regs.roots() == [x86.arm_x0 + 17]
		}
	}
	// Zero-modifier and strip encodings reserve the Rn field as all ones.
	for reserved in [u32(0xdac12007), 0xdac14008, 0xdac14be8] {
		assert decode_word(reserved, 0x1000)!.arm_unknown
	}
}

fn test_authenticated_control_flow_keeps_target_modifier_and_link_effects() {
	words := [u32(0xd71f0864), 0xd71f0c7f, 0xd61f087f, 0xd61f0c7f, 0xd73f0864, 0xd73f0c7f, 0xd63f087f,
		0xd63f0c7f, 0xd65f0bff, 0xd65f0fff]
	names := ['braa', 'brab', 'braaz', 'brabz', 'blraa', 'blrab', 'blraaz', 'blrabz', 'retaa',
		'retab']
	for i, word in words {
		ins := decode_word(word, 0x1000)!
		assert ins.mnemonic == names[i] && !ins.arm_unknown
		assert ins.flow == if i < 4 {
			x86.Flow.indirect_jump
		} else if i < 8 {
			x86.Flow.indirect_call
		} else {
			x86.Flow.ret
		}
		assert !ins.reads_memory && !ins.writes_memory
		if i < 8 {
			assert ins.operands[0].reg == .x3 && ins.read_regs.contains(x86.arm_x0 + 3)
			assert ins.write_regs.contains(x86.arm_x0 + 30) == (i >= 4)
			assert ins.visible_count == if i % 4 >= 2 { 1 } else { 2 }
		} else {
			assert ins.visible_count == 0 && ins.text == names[i]
			assert ins.read_regs.roots() == [x86.arm_x0 + 30, x86.arm_sp]
			assert ins.write_regs.is_empty()
		}
	}
}
