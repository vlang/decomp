// vtest vflags: -ownership
module metadata

import arm64
import discover
import image

fn arm_metadata_image(words []u32) image.Image {
	mut data := []u8{len: words.len * 4 + 0x100}
	for i, word in words {
		for j in 0 .. 4 { data[i * 4 + j] = u8(word >> (j * 8)) }
	}
	return image.Image{
		data:     data
		arch:     .aarch64
		abi:      .aapcs64
		format:   .elf
		entry:    0x1000
		mappings: [
			image.Mapping{ va: 0x1000, size: u64(words.len * 4), file_size: u64(words.len * 4), readable: true, executable: true },
			image.Mapping{ va: 0x2000, size: 0x100, file_size: 0x100, file_offset: u64(words.len * 4), readable: true },
		]
	}
}

fn test_arm64_class_code_tracks_table_store_and_this_return() {
	// adrp x1,0x2000; add x1,x1,#32; str x1,[x0]; ret
	img := arm_metadata_image([u32(0xb0000001), 0x91008021, 0xf9000001, 0xd65f03c0])
	program := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	aps := [u64(0x2020)]
	refs := class_prescan(&img, &program, &aps)
	assert refs.len == 1 && refs[0].table == 0
	ids := [0]
	facts := class_walk(&img, &program, &aps, &ids)
	assert facts.events.any(it.kind == .store && it.base == .this_ && it.table == 0 && it.offset == 0)
	assert facts.events.any(it.kind == .return_ && it.returns_this)
}

fn test_arm64_runtime_string_registers_and_call_clobbers() {
	img := arm_metadata_image([u32(0xb0000000), 0x91010000, 0x528000e1, 0xd65f03c0])
	mut state := SourceState{}
	for i, word in [u32(0xb0000000), 0x91010000, 0x528000e1] {
		ins := arm64.decode_word(word, 0x1000 + u64(i * 4))!
		source_arm64_step(&img, &ins, false, mut state)
	}
	assert state.regs[134] == SourceArg{.address, 0x2040}
	assert state.regs[135] == SourceArg{.integer, 7}
	// A constrained-unpredictable writeback must erase all inferred values.
	unknown := arm64.decode_word(0xf8408400, 0x100c)!
	assert unknown.arm_unknown
	source_arm64_step(&img, &unknown, false, mut state)
	assert state.regs[134].kind == .unknown && state.regs[135].kind == .unknown
}

fn test_arm64_adjustor_thunk() {
	// sub x0,x0,#8; b target; target: ret
	img := arm_metadata_image([u32(0xd1002000), 0x14000001, 0xd65f03c0])
	program := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false, extra_entries: [u64(0x1008)] })!
	thunk := class_this_thunk(&img, &program, 0x1000)?
	assert thunk.target == 0x1008 && thunk.adjust == -8
}
