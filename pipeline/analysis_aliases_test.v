// vtest vflags: -ownership
module pipeline

import analysis
import arm64
import discover
import image
import ir
import x86

fn alias_test_session(instructions []x86.Instruction, architecture image.Arch) Session {
	end := instructions.last().next_address()
	count := instructions.len
	call_address := instructions.last().address
	function := discover.Function{
		address:      0x1000
		instructions: instructions
		blocks:       [discover.Block{ address: 0x1000, end_address: end, end: .tail_call, instructions: []int{len: count, init: index} }]
		calls:        [discover.Call{ address: call_address, slot: 0x4000, tail: true, indirect: true }]
	}
	return Session{ img: image.Image{ arch: architecture }, program: discover.Program{ functions: [function] } }
}

fn alias_test_x86(bytes []u8) Session {
	mut instructions := []x86.Instruction{}
	mut offset := 0
	for offset < bytes.len {
		ins := x86.decode(&bytes[offset..], 0x1000 + u64(offset)) or { panic(err) }
		offset += ins.length
		instructions << ins
	}
	return alias_test_session(instructions, .x86_64)
}

fn alias_test_arm(words []u32) Session {
	mut instructions := []x86.Instruction{}
	for index, word in words {
		instructions << arm64.decode_word(word, 0x1000 + u64(index * 4)) or { panic(err) }
	}
	return alias_test_session(instructions, .aarch64)
}

fn alias_test_prototype(abi ir.Abi, inputs []int, scratch []int) analysis.Prototype {
	mut reads := analysis.RegisterSet{}
	mut writes := analysis.RegisterSet{}
	mut clobbers := analysis.RegisterSet{}
	for reg in inputs { reads.insert(reg) }
	for reg in scratch { clobbers.insert(reg) }
	writes.insert(ir.result_register(abi))
	return analysis.Prototype{ abi: abi, has_abi: true, asserted: true, lifted: true, reads: reads, writes: writes, clobbers: clobbers }
}

fn test_import_alias_allows_x86_plt_but_preserves_asserted_parameter_storage() {
	proto := alias_test_prototype(.sysv, [7], [])
	plt := alias_test_x86([u8(0xff), 0x25, 0xfa, 0x0f, 0, 0])
	assert plt.transparent_import_alias(0x1000, &proto)
	cet := alias_test_x86([u8(0xf3), 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0xf6, 0x0f, 0, 0])
	assert cet.transparent_import_alias(0x1000, &proto)
	// mov edi,42; jmp [rip+disp] supplies an argument instead of forwarding it.
	wrapper := alias_test_x86([u8(0xbf), 42, 0, 0, 0, 0xff, 0x25, 0xf5, 0x0f, 0, 0])
	assert !wrapper.transparent_import_alias(0x1000, &proto)
}

fn test_import_alias_tracks_complete_scratch_definitions_and_declared_effects() {
	// mov r11,0x4000; jmp r11 needs no incoming target register.
	bytes := [u8(0x49), 0xbb, 0, 0x40, 0, 0, 0, 0, 0, 0, 0x41, 0xff, 0xe3]
	defined := alias_test_x86(bytes)
	allowed := alias_test_prototype(.sysv, [7], [11])
	assert defined.transparent_import_alias(0x1000, &allowed)
	preserved := alias_test_prototype(.sysv, [7], [])
	assert !defined.transparent_import_alias(0x1000, &preserved)
	partial := alias_test_x86([u8(0x41), 0xb3, 1, 0x41, 0xff, 0xe3]) // mov r11b,1; jmp r11
	assert !partial.transparent_import_alias(0x1000, &allowed)
	undefined := alias_test_x86([u8(0x41), 0xff, 0xe3])
	declared_target := alias_test_prototype(.sysv, [11], [])
	assert !undefined.transparent_import_alias(0x1000, &declared_target)
	// mov r11,rcx; jmp [rip+disp] adds an input unless RCX is declared.
	extra_read := alias_test_x86([u8(0x49), 0x89, 0xcb, 0xff, 0x25, 0xf7, 0x0f, 0, 0])
	assert !extra_read.transparent_import_alias(0x1000, &allowed)
	declared_read := alias_test_prototype(.sysv, [1], [11])
	assert extra_read.transparent_import_alias(0x1000, &declared_read)
	narrow := analysis.Prototype{ ...declared_read, params: [analysis.ProtoParam{ loc: analysis.Location{ reg: 1 }, bits: 32 }] }
	assert !extra_read.transparent_import_alias(0x1000, &narrow)
	read32 := alias_test_x86([u8(0x41), 0x89, 0xcb, 0xff, 0x25, 0xf7, 0x0f, 0, 0]) // mov r11d,ecx
	assert read32.transparent_import_alias(0x1000, &narrow)
}

fn test_import_alias_canonicalizes_vector_writes_to_scalar_contract_limbs() {
	// movups xmm0,[rip+disp]; jmp [rip+disp]
	s := alias_test_x86([u8(0x0f), 0x10, 0x05, 0xf9, 0x0f, 0, 0, 0xff, 0x25, 0xf3, 0x1f, 0, 0])
	allowed := alias_test_prototype(.sysv, [], [70, 71])
	assert s.transparent_import_alias(0x1000, &allowed)
	low_argument := alias_test_prototype(.sysv, [70], [71])
	assert !s.transparent_import_alias(0x1000, &low_argument)
	missing_high_clobber := alias_test_prototype(.sysv, [], [70])
	assert !s.transparent_import_alias(0x1000, &missing_high_clobber)
}

fn test_import_alias_accepts_arm_veneer_only_when_scratch_effects_preserve_custom_inputs() {
	// adrp x16,0x4000; ldr x17,[x16,#8]; add x16,x16,#8; br x17
	s := alias_test_arm([u32(0xf0000010), 0xf9400611, 0x91002210, 0xd61f0220])
	ordinary := alias_test_prototype(.aapcs64, [134], [150, 151])
	assert s.transparent_import_alias(0x1000, &ordinary)
	for input in [150, 151] {
		custom := alias_test_prototype(.aapcs64, [input], [150, 151])
		assert !s.transparent_import_alias(0x1000, &custom)
	}
	preserved := alias_test_prototype(.aapcs64, [134], [])
	assert !s.transparent_import_alias(0x1000, &preserved)
	undefined := alias_test_arm([u32(0xd61f0220)]) // br x17 without defining it
	assert !undefined.transparent_import_alias(0x1000, &ordinary)
}

fn test_import_alias_rejects_stack_memory_unknown_and_additional_control_flow() {
	proto := alias_test_prototype(.sysv, [7], [1, 2, 3, 4, 16, 17, 18, 19, 20, 21])
	for bytes in [
		[u8(0x48), 0x83, 0xec, 8, 0xff, 0x25, 0xf6, 0x0f, 0, 0], // sub rsp,8
		[u8(0x48), 0x89, 0x07, 0xff, 0x25, 0xf7, 0x0f, 0, 0], // mov [rdi],rax
		[u8(0xb8), 0, 0, 0, 0, 0xb9, 0, 0, 0, 0, 0x0f, 0xa2, 0xff, 0x25, 0xee, 0x0f, 0, 0], // CPUID remains unmodeled here
		[u8(0x75), 0, 0xff, 0x25, 0xf8, 0x0f, 0, 0], // conditional branch before tail
	] {
		s := alias_test_x86(bytes)
		assert !s.transparent_import_alias(0x1000, &proto)
	}
	mut multiple := alias_test_x86([u8(0xff), 0x25, 0xfa, 0x0f, 0, 0])
	multiple.program.functions[0].blocks << discover.Block{ address: 0x1006 }
	assert !multiple.transparent_import_alias(0x1000, &proto)
	missing := Session{}
	assert !missing.transparent_import_alias(0x1000, &proto)
}
