// vtest vflags: -ownership
// SPDX-License-Identifier: MIT
module arm64

import x86

// These instruction words were independently checked using LLVM's AArch64
// disassembler. Assertions describe architectural operands, not decoder masks.
fn instruction(word u32) x86.Instruction { return decode_word(word, 0x1000) or { panic(err) } }

fn test_decode_native_integer_and_flag_families() {
	words := {
		u32(0x910043ff): 'add' // add sp, sp, #16
		0xd10043ff:      'sub'
		0xab020020:      'adds'
		0xeb02003f:      'subs' // cmp x1, x2
		0x9a020020:      'adc'
		0xfa020020:      'sbcs'
		0x8a020020:      'and'
		0xaa0203e0:      'orr' // mov x0, x2
		0xca020020:      'eor'
		0x8a220020:      'bic'
		0xd2802460:      'movz'
		0xf2a24680:      'movk'
		0x92800000:      'movn'
		0x93407c20:      'sbfm'
		0xd3407c20:      'ubfm'
		0xb3407c20:      'bfm'
		0x93c21c20:      'extr'
		0x9ac20820:      'udiv'
		0x9ac20c20:      'sdiv'
		0x9ac22020:      'lslv'
		0x9ac22420:      'lsrv'
		0x9ac22820:      'asrv'
		0x9ac22c20:      'rorv'
		0xdac01020:      'clz'
		0xdac01420:      'cls'
		0xdac00020:      'rbit'
		0xdac00420:      'rev16'
		0xdac00820:      'rev32'
		0xdac00c20:      'rev'
		0x9b020c20:      'madd'
		0x9b028c20:      'msub'
		0x9b220c20:      'smaddl'
		0x9ba20c20:      'umaddl'
		0x9b427c20:      'smulh'
		0x9bc27c20:      'umulh'
		0x9a820020:      'csel'
		0x9a820420:      'csinc'
		0xda820020:      'csinv'
		0xda820420:      'csneg'
		0xfa410000:      'ccmp'
		0x3a410800:      'ccmn'
	}
	for word, expected in words {
		ins := instruction(word)
		assert !ins.arm_unknown, '0x${word:x}: ${ins.text}'
		assert ins.mnemonic == expected, '0x${word:x}: ${ins.text}'
		assert ins.is_arm64 && ins.length == 4 && ins.word == word
	}
	add := instruction(0xab020020)
	assert add.operands[0].reg == .x0 && add.operands[1].reg == .x1 && add.operands[2].reg == .x2
	for root in [x86.arm_n, x86.arm_z, x86.arm_c, x86.arm_v] {
		assert add.write_regs.contains(root)
	}
	assert add.read_regs.contains(x86.arm_x0 + 1) && add.read_regs.contains(x86.arm_x0 + 2)
	assert !add.read_regs.contains(x86.arm_x0)
	assert instruction(0x9a020020).read_regs.contains(x86.arm_c)
}

fn test_zero_and_stack_registers_are_distinct() {
	stack := instruction(0x910043ff)
	assert stack.operands[0].reg == .arm_sp && stack.operands[1].reg == .arm_sp
	assert stack.read_regs.contains(x86.arm_sp) && stack.write_regs.contains(x86.arm_sp)
	cmp := instruction(0xeb02003f)
	assert cmp.operands[0].reg == .xzr
	assert !cmp.write_regs.contains(x86.arm_sp)
	assert x86.Register.xzr.root() == -1 && x86.Register.wzr.root() == -1
	assert x86.Register.w12.root() == x86.Register.x12.root()
	assert x86.Register.w12.width() == 32 && x86.Register.x12.width() == 64
	assert x86.Register.arm_sp.root() == x86.arm_sp
	assert x86.Register.wsp.root() == x86.arm_sp
}

fn test_shift_extend_and_immediate_decoding() {
	shift := instruction(0x8b020c20) // add x0, x1, x2, lsl #3
	assert shift.operands[2].shift_kind == .lsl && shift.operands[2].shift == 3
	extended := instruction(0x8b224420) // add x0, x1, w2, uxtw #1
	assert extended.operands[2].reg == .w2
	assert extended.operands[2].extend == .uxtw && extended.operands[2].shift == 1
	mask_ins := instruction(0x92401c20) // and x0, x1, #0xff
	assert mask_ins.operands[2].immediate == 255
	assert instruction(0xd2802460).operands[1].immediate == 0x123
	assert instruction(0xf2a24680).operands[1].shift == 16
	assert instruction(0x10000080).operands[1].immediate == 0x1010
	page := decode_word(0x90000000, 0x1234) or { panic(err) }
	assert page.operands[1].immediate == 0x1000
	assert logical_mask(1, 7, 0, 64)? == 255
	if _ := logical_mask(1, 63, 0, 64) {
		assert false, 'reserved all-ones logical immediate accepted'
	}
}

fn test_branch_targets_and_control_effects() {
	call := instruction(0x97ffffff)
	assert call.mnemonic == 'bl' && call.flow == .call && call.target == 0xffc
	assert call.write_regs.contains(x86.arm_x0 + 30)
	assert call.next_address() == 0x1004
	branch := instruction(0x54ffffe1)
	assert branch.mnemonic == 'b.ne' && branch.flow == .conditional_jump && branch.target == 0xffc
	assert branch.arm_condition == 1 && branch.read_regs.contains(x86.arm_z)
	zero := instruction(0xb4ffffe0)
	assert zero.mnemonic == 'cbz' && zero.target == 0xffc
	assert zero.read_regs.contains(x86.arm_x0) && !zero.read_regs.contains(x86.arm_z)
	bit := instruction(0xb7ffffe0)
	assert bit.mnemonic == 'tbnz' && bit.operands[1].immediate == 63 && bit.target == 0xffc
	assert instruction(0xd61f0200).flow == .indirect_jump
	assert instruction(0xd63f0200).flow == .indirect_call
	ret := instruction(0xd65f03c0)
	assert ret.flow == .ret && ret.read_regs.contains(x86.arm_x0 + 30)
	assert !ret.write_regs.contains(x86.arm_sp)
	assert instruction(0xd4200020).flow == .trap
	assert instruction(0).flow == .trap
}

fn test_load_store_addressing_and_register_effects() {
	load := instruction(0xf9400c20) // ldr x0, [x1, #24]
	assert load.mnemonic == 'ldr' && load.reads_memory && !load.writes_memory
	assert load.operands[1].width == 64 && load.operands[1].mem.displacement == 24
	assert load.operands[1].mem.base == .x1 && !load.operands[1].mem.writeback
	pre := instruction(0xf85f8c20)
	assert pre.operands[1].mem.writeback && !pre.operands[1].mem.post_index
	assert pre.operands[1].mem.displacement == -8
	assert pre.write_regs.contains(x86.arm_x0 + 1)
	post := instruction(0xf8408420)
	assert post.operands[1].mem.writeback && post.operands[1].mem.post_index
	assert post.operands[1].mem.displacement == 8
	indexed := instruction(0xb8a2d820)
	assert indexed.mnemonic == 'ldrsw' && indexed.operands[0].reg == .x0
	assert indexed.operands[1].width == 32
	assert indexed.operands[1].mem.index == .w2
	assert indexed.operands[1].mem.index_extend == .sxtw && indexed.operands[1].mem.index_shift == 2
	signed_byte := instruction(0x39800420)
	assert signed_byte.mnemonic == 'ldrsb'
	assert signed_byte.operands[0].width == 64 && signed_byte.operands[1].width == 8
	literal := instruction(0x58000080)
	assert literal.operands[1].mem.has_absolute
	assert literal.constant_memory_address()? == 0x1010
}

fn test_pairs_vector_memory_and_overlap_fallback() {
	push := instruction(0xa9bf7bfd)
	assert push.mnemonic == 'stp' && push.writes_memory
	assert push.operands[0].reg == .x29 && push.operands[1].reg == .x30
	assert push.operands[2].mem.base == .arm_sp
	assert push.operands[2].mem.displacement == -16 && push.operands[2].mem.writeback
	pop := instruction(0xa8c17bfd)
	assert pop.mnemonic == 'ldp' && pop.operands[2].mem.post_index
	assert pop.operands[2].mem.displacement == 16
	quad := instruction(0x3dc00000)
	assert quad.operands[0].reg == .q0 && quad.operands[1].width == 128
	assert quad.write_regs.contains(x86.arm_v0) && quad.write_regs.contains(x86.arm_v0 + 1)
	overlap := instruction(0xf8408400) // ldr x0, [x0], #8: constrained unpredictable
	assert overlap.arm_unknown && overlap.writes_memory && overlap.reads_memory
}

fn test_scalar_floating_and_vector_words() {
	words := {
		u32(0x1e204000): 'fmov'
		0x1e604000:      'fmov'
		0x1e202800:      'fadd'
		0x1e603800:      'fsub'
		0x1e200800:      'fmul'
		0x1e601800:      'fdiv'
		0x1e21c000:      'fsqrt'
		0x1e20c000:      'fabs'
		0x1e214000:      'fneg'
		0x1e22c000:      'fcvt'
		0x1e624000:      'fcvt'
		0x9e620000:      'scvtf'
		0x9e630000:      'ucvtf'
		0x9e780000:      'fcvtzs'
		0x9e790000:      'fcvtzu'
		0x9e660000:      'fmov'
		0x9e670000:      'fmov'
		0x1e602000:      'fcmp'
		0x1e602010:      'fcmpe'
		0x1f000000:      'fmadd'
		0x1f008000:      'fmsub'
		0x4e208400:      'add'
		0x6e208400:      'sub'
		0x4e209c00:      'mul'
		0x4e20d400:      'fadd'
		0x4ea0d400:      'fsub'
		0x6e20dc00:      'fmul'
		0x6e20fc00:      'fdiv'
		0x4e040c20:      'dup'
		0x6e031420:      'ins'
		0x4e031c20:      'ins'
		0x0e0f3c20:      'umov'
		0x4e183c20:      'umov'
		0x0e0f2c20:      'smov'
		0x4f00e400:      'movi'
		0x6f00e400:      'movi'
		0x4f215420:      'shl'
		0x4f3f0420:      'sshr'
		0x6f3f0420:      'ushr'
		0x4f001640:      'orr'
		0x6f001640:      'bic'
		0x4f00f400:      'fmov'
		0x6f00f400:      'fmov'
	}
	for word, expected in words {
		ins := instruction(word)
		assert !ins.arm_unknown && ins.mnemonic == expected, '0x${word:x}: ${ins.text}'
	}
	move := instruction(0x1e204000)
	assert move.operands[0].reg == .s0 && move.operands[1].reg == .s0
	assert move.write_regs.contains(x86.arm_v0) && move.write_regs.contains(x86.arm_v0 + 1)
	assert instruction(0x4f001640).operands[1].immediate == 0x1200000012
	assert instruction(0x4f00f400).operands[1].immediate == 0x4000000040000000
	assert instruction(0x6f00f400).operands[1].immediate == 0x4000000000000000
	assert instruction(0x4f215420).operands[2].immediate == 1
}

fn test_unknown_and_truncated_words_remain_visible() {
	unknown := instruction(0x04800000) // SVE outside the fixed-width scalar/NEON model
	assert unknown.arm_unknown
	assert unknown.reads_memory && unknown.writes_memory
	for root in x86.arm_x0 .. x86.arm_fpsr + 1 {
		assert unknown.read_regs.contains(root) && unknown.write_regs.contains(root)
	}
	for count in 0 .. 4 {
		bytes := []u8{len: count}
		if _ := decode(&bytes, 0x1000) {
			assert false, 'truncated word accepted'
		}
	}
	bytes := [u8(0xc0), 3, 0x5f, 0xd6]
	assert decode(&bytes, 0x1000)!.flow == .ret
	if _ := decode(&bytes, 0x1001) {
		assert false, 'unaligned instruction accepted'
	}
}

fn test_extended_register_set_has_no_architecture_aliases() {
	mut a := x86.RegSet{}
	mut b := x86.RegSet{}
	for root in [x86.root_rax, x86.arm_x0, x86.arm_sp, x86.arm_v0, x86.arm_v0 + 63] {
		a.insert(root)
	}
	for root in [x86.arm_sp, x86.arm_v0 + 63] { b.insert(root) }
	assert a.intersection(b) == b
	assert a.difference(b).roots() == [x86.root_rax, x86.arm_x0, x86.arm_v0]
	assert a.union(b) == a
	assert !a.contains(-1) && !a.contains(x86.num_roots)
	assert x86.Register.q31.root() == x86.arm_v0 + 62
	assert x86.root_width(x86.arm_n) == 1 && x86.root_width(x86.arm_v0) == 64
}

fn opcode_for_test(word u32) u32 {
	ins := instruction(word)
	return semantic_opcode(&ins)
}

fn test_semantic_opcode_preserves_arrangements_and_normalizes_addresses() {
	assert opcode_for_test(0x4e208400) != opcode_for_test(0x4e608400)
	assert opcode_for_test(0x4e20d400) != opcode_for_test(0x4e60d400)
	assert opcode_for_test(0x94000001) == opcode_for_test(0x94001fff)
	assert opcode_for_test(0x54000021) == opcode_for_test(0x54ffffe1)
	assert opcode_for_test(0x90000000) == opcode_for_test(0xf0ffffe0)
	assert opcode_for_test(0x91000400) == opcode_for_test(0x913ffc00)
	assert opcode_for_test(0xf9400400) == opcode_for_test(0xf97ffc00)
	assert opcode_for_test(0x04800000) != opcode_for_test(0x04800001)
}

fn test_barriers_nzcv_and_simd_assembly_text() {
	for word in [u32(0xd5033bbf), 0xd5033b9f, 0xd5033fdf, 0xd503203f] {
		ins := instruction(word)
		assert !ins.arm_unknown && ins.read_regs.is_empty() && ins.write_regs.is_empty()
	}
	read := instruction(0xd53b4200)
	assert read.mnemonic == 'mrs' && read.text == 'mrs x0, nzcv'
	assert read.read_regs.contains(x86.arm_c) && read.write_regs.contains(x86.arm_x0)
	write := instruction(0xd51b4201)
	assert write.mnemonic == 'msr' && write.text == 'msr nzcv, x1'
	assert write.read_regs.contains(x86.arm_x0 + 1) && write.write_regs.contains(x86.arm_n)
	assert instruction(0x4e208400).text == 'add v0.16b, v0.16b, v0.16b'
	assert instruction(0x4e20d400).text == 'fadd v0.4s, v0.4s, v0.4s'
	assert instruction(0x4e040c20).text == 'dup v0.4s, w1'
	assert instruction(0x6e031420).text == 'ins v0.b[1], v1.b[2]'
}

fn test_neon_permutations_and_table_register_wrap() {
	words := {
		u32(0x4e023820): 'zip1'
		0x4e027820:      'zip2'
		0x4e021820:      'uzp1'
		0x4e025820:      'uzp2'
		0x4e022820:      'trn1'
		0x4e026820:      'trn2'
		0x4e200820:      'rev64'
		0x6e200820:      'rev32'
		0x4e201820:      'rev16'
		0x4e205820:      'cnt'
		0x4e020020:      'tbl'
		0x4e021020:      'tbx'
	}
	for word, expected in words {
		ins := instruction(word)
		assert !ins.arm_unknown && ins.mnemonic == expected, ins.text
	}
	table := instruction(0x4e0263e0) // tbl v0.16b,{v31.16b,v0.16b,v1.16b,v2.16b},v2.16b
	assert table.operands.len == 6
	assert table.operands[1].reg == .q31 && table.operands[2].reg == .q0
	assert table.read_regs.contains(x86.arm_v0 + 63)
	assert table.text.contains('{ v31.16b, v0.16b, v1.16b, v2.16b }')
}

fn test_pointer_authentication_and_lse_access_sets() {
	pac := instruction(0xd503237f)
	assert pac.text == 'pacibsp' && pac.visible_count == 0
	assert pac.read_regs.contains(x86.arm_sp) && pac.write_regs.contains(x86.Register.x30.root())
	assert !pac.reads_memory && !pac.writes_memory
	ret := instruction(0xd65f0fff)
	assert ret.text == 'retab' && ret.flow == .ret
	assert ret.read_regs.contains(x86.Register.x30.root()) && ret.read_regs.contains(x86.arm_sp)
	assert ret.write_regs.is_empty()
	call := instruction(0xd73f0864)
	assert call.text == 'blraa x3, x4' && call.flow == .indirect_call
	assert call.read_regs.contains(x86.Register.x3.root()) && call.read_regs.contains(x86.Register.x4.root())
	assert call.write_regs.contains(x86.Register.x30.root())
	assert instruction(0xd61f087f).text == 'braaz x3'
	assert instruction(0xd61f0860).flow == .stop
	assert instruction(0xdac123e3).text == 'paciza x3'

	cas := instruction(0x08e2fc83)
	assert cas.text == 'casalb w2, w3, [x4]'
	assert cas.operands[2].width == 8 && cas.reads_memory && cas.writes_memory
	assert cas.read_regs.contains(x86.Register.x3.root())
	assert cas.write_regs.contains(x86.Register.x2.root()) && !cas.write_regs.contains(x86.Register.x3.root())
	add := instruction(0xb8e20083)
	assert add.text == 'ldaddal w2, w3, [x4]'
	assert add.read_regs.contains(x86.Register.x2.root())
	assert add.write_regs.contains(x86.Register.x3.root()) && !add.write_regs.contains(x86.Register.x2.root())
	assert !add.sets_flags && !cas.sets_flags
	assert instruction(0x6eb03820).text == 'uaddlv d0, v1.4s'
	assert instruction(0x0eb1b820).arm_unknown // ADDV has no 2S form.
}
