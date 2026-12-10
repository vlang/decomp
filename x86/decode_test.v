// vtest vflags: -ownership
module x86

fn test_bmi_bextr_flag_constants_and_xlat_implicit_index() {
	bextr := [u8(0xc4), 0xe2, 0x70, 0xf7, 0xc3]
	bit_extract := decode(&bextr, 0) or { panic(err) }
	assert bit_extract.flags_written & 0x801 == 0x801
	assert bit_extract.flags_undefined & 0x801 == 0
	for bytes in [[u8(0xd7)], [u8(0x67), 0xd7]] {
		ins := decode(&bytes, 0) or { panic(err) }
		assert ins.read_regs.contains(0)
		assert ins.read_regs.contains(3)
		assert ins.write_regs.contains(0)
		assert ins.operands[0].mem.index == .al
		assert ins.operands[0].mem.scale == 1
	}
}

fn test_decode_arithmetic_and_flag_effects() {
	bytes := [u8(0x48), 0x01, 0xd8]
	ins := decode(&bytes, 0x1000) or { panic(err) }
	assert ins.mnemonic == 'add'
	assert ins.length == 3
	assert ins.visible_count == 2
	assert ins.operands[0].reg == .rax
	assert ins.operands[1].reg == .rbx
	assert ins.operands[0].width == 64
	assert ins.read_regs.contains(root_rax)
	assert ins.read_regs.contains(root_rbx)
	assert ins.write_regs.contains(root_rax)
	assert ins.write_regs.contains(root_of)
	assert ins.write_regs.contains(root_zf)
	assert ins.flow == .next
	assert ins.text.contains('rax')
}

fn test_decode_rip_relative_and_sib_addresses() {
	bytes := [u8(0x48), 0x8b, 0x05, 0x34, 0x12, 0, 0]
	ins := decode(&bytes, 0x1000) or { panic(err) }
	assert ins.mnemonic == 'mov'
	assert ins.operands[1].kind == .memory
	assert ins.operands[1].mem.base == .rip
	assert ins.operands[1].mem.has_absolute
	assert ins.constant_memory_address()? == 0x223b
	assert ins.reads_memory
	assert !ins.writes_memory
	lea_bytes := [u8(0x48), 0x8d, 0x44, 0x8f, 0xf0]
	lea := decode(&lea_bytes, 0x2000) or { panic(err) }
	assert lea.mnemonic == 'lea'
	assert lea.operands[1].mem.base == .rdi
	assert lea.operands[1].mem.index == .rcx
	assert lea.operands[1].mem.scale == 4
	assert lea.operands[1].mem.displacement == -16
	assert lea.operands[1].mem.address_only
	assert !lea.reads_memory
	assert lea.read_regs.contains(root_rdi)
	assert lea.read_regs.contains(root_rcx)
}

fn test_control_flow_targets_and_signed_displacements() {
	call_bytes := [u8(0xe8), 0xfb, 0xff, 0xff, 0xff]
	call := decode(&call_bytes, 0x1000) or { panic(err) }
	assert call.flow == .call
	assert call.has_target
	assert call.target == 0x1000
	assert call.next_address() == 0x1005
	branch_bytes := [u8(0x75), 0xfc]
	branch := decode(&branch_bytes, 0x1000) or { panic(err) }
	assert branch.flow == .conditional_jump
	assert branch.target == 0xffe
	assert branch.read_regs.contains(root_zf)
	assert branch.is_terminator()
	indirect_bytes := [u8(0xff), 0x25, 0x10, 0, 0, 0]
	indirect := decode(&indirect_bytes, 0x1000) or { panic(err) }
	assert indirect.flow == .indirect_jump
	assert !indirect.has_target
	assert indirect.constant_memory_address()? == 0x1016
}

fn test_vector_encodings_and_upper_lane_writes() {
	bytes := [u8(0xc5), 0xf8, 0x57, 0xc0]
	ins := decode(&bytes, 0) or { panic(err) }
	assert ins.mnemonic == 'vxorps'
	assert ins.length == 4
	assert ins.operands[0].reg == .xmm0
	assert ins.write_regs.contains(root_xmm0)
	assert ins.write_regs.contains(root_ymm0h)
	evex_bytes := [u8(0x62), 0xf1, 0x7c, 0x48, 0x58, 0xc1]
	evex := decode(&evex_bytes, 0) or { panic(err) }
	assert evex.mnemonic == 'vaddps'
	assert evex.length == 6
	assert evex.operands[0].width == 512
	assert evex.write_regs.contains(root_xmm0)
	assert evex.write_regs.contains(root_ymm0h)
	assert evex.write_regs.contains(vector_lane(0, 7))
	assert !evex.read_regs.contains(root_k0)
	assert ins.write_regs.contains(vector_lane(0, 7))
}

fn test_implicit_memory_and_segment_effects() {
	bytes := [u8(0xf3), 0xa4]
	ins := decode(&bytes, 0) or { panic(err) }
	assert ins.mnemonic == 'movsb'
	assert ins.rep
	assert ins.reads_memory && ins.writes_memory
	assert ins.read_regs.contains(root_df)
	assert ins.read_regs.contains(root_rcx)
	assert ins.write_regs.contains(root_rcx)
	fs_bytes := [u8(0x64), 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0]
	fs := decode(&fs_bytes, 0) or { panic(err) }
	assert fs.operands[1].mem.segment == .fs
	assert !fs.operands[1].mem.has_absolute
	assert fs.operands[1].mem.has_constant_offset
	assert fs.operands[1].mem.absolute == 0x28
	assert fs.read_regs.contains(root_fs_base)
}

fn test_segment_relative_offsets_keep_resolved_ip_and_address_width() {
	fs_rip := [u8(0x64), 0x48, 0x8b, 0x05, 0x20, 0, 0, 0]
	ins := decode(&fs_rip, 0x1000) or { panic(err) }
	m := &ins.operands[1].mem
	assert m.base == .rip && m.segment == .fs
	assert m.has_constant_offset && !m.has_absolute
	assert m.absolute == 0x1028
	assert m.address_width == 64
	if _ := ins.constant_memory_address() {
		assert false, 'FS base is not a constant'
	}
	gs_32 := [u8(0x65), 0x67, 0x48, 0x8b, 0x04, 0x25, 0xf8, 0xff, 0xff, 0xff]
	gs := decode(&gs_32, 0x1000) or { panic(err) }
	assert gs.operands[1].mem.has_constant_offset
	assert gs.operands[1].mem.absolute == 0xfffffff8
	assert gs.operands[1].mem.address_width == 32
	lea_fs := [u8(0x64), 0x48, 0x8d, 0x05, 0x20, 0, 0, 0]
	lea := decode(&lea_fs, 0x1000) or { panic(err) }
	assert lea.operands[1].mem.address_only
	assert lea.operands[1].mem.has_absolute
	assert lea.constant_memory_address()? == 0x1028
	assert !lea.read_regs.contains(root_fs_base)
}

fn test_invalid_and_truncated_encodings_are_errors() {
	empty := []u8{}
	if _ := decode(&empty, 0) {
		assert false, 'empty instruction decoded'
	}
	truncated := [u8(0x0f)]
	if _ := decode(&truncated, 0) {
		assert false, 'truncated opcode decoded'
	}
	long := []u8{len: 16, init: 0x66}
	if _ := decode(&long, 0) {
		assert false, 'overlong prefix sequence decoded'
	}
	trap_bytes := [u8(0x0f), 0x0b]
	trap := decode(&trap_bytes, 0) or { panic(err) }
	assert trap.flow == .trap
}

fn test_register_roots_and_slices() {
	assert Register.eax.root() == root_rax
	assert Register.ah.root() == root_rax
	assert Register.ah.low_bit() == 8
	assert Register.ah.width() == 8
	assert Register.r15d.root() == 15
	assert Register.r15d.width() == 32
	assert Register.r8b.root() == 8
	assert Register.rip.root() == -1
	mut regs := RegSet{}
	regs.add_register(.ymm3)
	assert regs.contains(root_xmm0 + 3)
	assert regs.contains(root_ymm0h + 3)
	regs.add_register(.st0)
	assert regs.contains(root_fpr0 + 7)
	assert root_name(root_fpsw) == 'fpsw'
	assert root_width(root_fpr0) == 80
}

fn test_state_restore_access_sets_cover_vector_aliases() {
	legacy := decode(&[u8(0x48), 0x0f, 0xae, 0x08], 0)!
	assert legacy.mnemonic == 'fxrstor64' && legacy.reads_memory
	assert legacy.write_regs.contains(root_xmm0) && legacy.write_regs.contains(root_mxcsr)
	assert !legacy.write_regs.contains(root_ymm0h) && !legacy.write_regs.contains(root_k0)
	assert !legacy.write_regs.contains(vector_lane(0, 4))

	restore := decode(&[u8(0x0f), 0xae, 0x28], 0)!
	assert restore.mnemonic == 'xrstor' && restore.reads_memory
	for root in [root_xmm0, root_ymm0h, vector_lane(0, 7), vector_lane(31, 3), root_k0 + 7] {
		assert restore.read_regs.contains(root) && restore.write_regs.contains(root)
	}
	save := decode(&[u8(0x0f), 0xae, 0x20], 0)!
	assert save.mnemonic == 'xsave' && save.writes_memory
	assert save.read_regs.contains(vector_lane(31, 7)) && save.read_regs.contains(root_k0 + 7)
	assert save.write_regs.is_empty()
}
