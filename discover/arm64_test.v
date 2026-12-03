// vtest vflags: -ownership
module discover

import image

fn arm64_words(words []u32) []u8 {
	mut bytes := []u8{cap: words.len * 4}
	for word in words {
		for byte in 0 .. 4 { bytes << u8(word >> (8 * byte)) }
	}
	return bytes
}

fn arm64_code(words []u32) image.Image {
	size := u64(words.len * 4)
	return image.Image{ data: arm64_words(words), arch: .aarch64, abi: .aapcs64, format: .elf, entry: 0x1000, mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size, readable: true, executable: true }] }
}

fn test_arm64_discovery_calls_and_instruction_alignment() {
	// bl callee; ret; nop; callee: movz w0,#42; ret
	img := arm64_code([u32(0x94000003), 0xd65f03c0, 0xd503201f, 0x52800540, 0xd65f03c0])
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, extra_entries: [u64(0x1001)] })!
	assert p.functions.len == 2
	assert p.functions[0].calls.len == 1 && p.functions[0].calls[0].target == 0x100c
	assert p.functions[1].address == 0x100c
	for f in p.functions {
		for ins in f.instructions {
			assert ins.length == 4 && ins.address & 3 == 0
		}
	}
	if _ := decode_at(&img, 0x1001) {
		assert false, 'unaligned ARM instruction accepted'
	}
	if _ := decode_at(&img, 0x1012) {
		assert false, 'truncated ARM instruction accepted'
	}
}

fn test_arm64_stack_pairs_and_frame_register() {
	// stp fp,lr,[sp,#-16]!; mov fp,sp; sub sp,sp,#32;
	// add sp,sp,#32; ldp fp,lr,[sp],#16; ret
	img := arm64_code([u32(0xa9bf7bfd), 0x910003fd, 0xd10083ff, 0x910083ff, 0xa8c17bfd, 0xd65f03c0])
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false })!
	assert p.functions.len == 1 && p.functions[0].blocks.len == 1
	assert p.functions[0].blocks[0].stack_depth == 0
	assert !p.functions[0].underflow
	assert !p.functions[0].invalid
}

fn test_arm64_noreturn_boundary_drops_the_speculative_tail_record() {
	// A framed caller ends in an unknown call at 0x1004. The next independently
	// known function begins at 0x1008 with the entry stack depth, so the final
	// graph treats that call as nonreturning, not a fall-in to the next function.
	img := arm64_code([u32(0xa9bf7bfd), 0x940007ff, 0xd65f03c0])
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, extra_entries: [u64(0x1008)] })!
	id := p.find_address(0x1000) or { panic('missing caller') }
	f := &p.functions[id]
	assert f.blocks[0].end == .noreturn
	assert f.calls.len == 1, '${f.calls}'
	assert f.calls[0].address == 0x1004 && f.calls[0].target == 0x3000
	assert !f.calls[0].tail && f.calls[0].noreturn && f.calls[0].heuristic
	assert f.exits.len == 0
}

fn test_arm64_adrp_import_thunk_references_and_noreturn() {
	mut img := arm64_code([u32(0xb0000010), 0xf9400211, 0x91000210, 0xd61f0220])
	img.imports << image.Import{ name: 'puts', slot: 0x2000 }
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false })!
	assert p.functions.len == 1 && p.functions[0].import_thunk
	assert p.functions[0].calls.len == 1 && p.functions[0].calls[0].slot == 0x2000
	assert p.functions[0].calls[0].name == 'puts'
	assert p.functions[0].references.any(it.target == 0x2000 && it.kind == 'read')
}

fn arm64_table_image(relative bool, writable bool, bad bool, wide_index bool) image.Image {
	// cmp w0,#3; b.hi default; adrp x1,table; add x1,x1,#0;
	// ldr x2,[x1,w0,uxtw #3]; br x2
	mut words := []u32{len: 64, init: 0xd4200000}
	words[0] = 0x71000c1f
	words[1] = 0x540003e8
	words[2] = 0xb0000001
	words[3] = 0x91000021
	words[4] = if relative {
		u32(0xb8a05822)
	} else if wide_index {
		u32(0xf8607822)
	} else {
		u32(0xf8605822)
	}
	if relative {
		// ldrsw x2,[x1,w0,uxtw #2]; add x2,x1,x2; br x2
		words[5] = 0x8b020022
		words[6] = 0xd61f0040
	} else {
		words[5] = 0xd61f0040
	}
	for index in [32, 34, 36, 38] {
		words[index] = 0x52800000 | u32(index << 5)
		words[index + 1] = 0xd65f03c0
	}
	mut data := arm64_words(words)
	data << []u8{len: 0x100}
	size := if relative { 4 } else { 8 }
	for i in 0 .. 4 {
		target := if bad && i == 2 { u64(0x1081) } else { u64(0x1080 + i * 8) }
		value := if relative { target - u64(0x2000) } else { target }
		for byte in 0 .. size { data[0x100 + i * size + byte] = u8(value >> (8 * byte)) }
	}
	return image.Image{
		data:     data
		arch:     .aarch64
		abi:      .aapcs64
		format:   .elf
		entry:    0x1000
		mappings: [
			image.Mapping{ va: 0x1000, size: 0x100, file_size: 0x100, readable: true, executable: true },
			image.Mapping{ va: 0x2000, size: 0x100, file_offset: 0x100, file_size: 0x100, readable: true, writable: writable },
		]
	}
}

fn test_arm64_guarded_absolute_and_signed_relative_tables() {
	for relative in [false, true] {
		img := arm64_table_image(relative, false, false, false)
		p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
		assert p.functions.len == 1
		assert p.functions[0].tables.len == 1
		table := &p.functions[0].tables[0]
		assert table.bound_proven
		assert table.targets == [u64(0x1080), 0x1088, 0x1090, 0x1098]
		assert table.address == 0x2000
		assert table.encoding.size == if relative { 4 } else { 8 }
		assert table.encoding.signed == relative
	}
}

fn test_arm64_table_proof_rejects_writable_unaligned_and_unbounded_high_bits() {
	for variant in 0 .. 3 {
		img := arm64_table_image(false, variant == 0, variant == 1, variant == 2)
		p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
		assert p.functions[0].tables.len == 0
		assert p.functions[0].unresolved_table_like == 1
	}
}

fn test_arm64_mapping_symbols_exclude_embedded_data() {
	mut img := arm64_code([u32(0xd65f03c0), 0xd65f03c0, 0x52800020, 0xd65f03c0])
	img.symbols << image.Symbol{ name: '$' + 'd.0', address: 0x1004, kind: .other }
	img.symbols << image.Symbol{ name: '$' + 'x.1', address: 0x1008, kind: .other }
	p := discover(&img, &Options{ gap_scan: true, pointer_scan: false })!
	assert !p.functions.any(it.address == 0x1004)
	assert p.functions.any(it.address == 0x1008)
}

fn test_arm64_table_constants_and_writeback_invalidation() {
	// movz x1,#2,lsl#16; str x0,[x1],#8; br x1
	img := arm64_code([u32(0xd2a00041), 0xf8008420, 0xd61f0020])
	mut state := arm64_table_state()
	first := decode_at(&img, 0x1000)!
	state.step(&first)
	assert state.regs[1].kind == .constant && state.regs[1].value == 0x20000
	second := decode_at(&img, 0x1004)!
	assert second.operands[1].mem.writeback
	state.step(&second)
	assert state.regs[1].kind == .unknown
}

fn test_arm64_relative_table_with_separate_sxtw() {
	mut img := arm64_table_image(true, false, false, false)
	// ldr w2,[x1,w0,uxtw #2]; add x2,x1,w2,sxtw
	for i, word in [u32(0xb8605822), 0x8b22c022] {
		for byte in 0 .. 4 { img.data[16 + i * 4 + byte] = u8(word >> (8 * byte)) }
	}
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	assert p.functions[0].tables[0].encoding == EntryEncoding{ size: 4, signed: true, base: 0x2000 }
	assert p.functions[0].tables[0].targets == [u64(0x1080), 0x1088, 0x1090, 0x1098]
}
