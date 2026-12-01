// SPDX-License-Identifier: MIT
// fd-discover/tests/rules.rs, depth.rs and msvc.rs boundary regressions.
module discover

import image

fn recovery_image(code []u8) image.Image {
	size := u64(code.len)
	return image.Image{
		data:     code
		arch:     .x86_64
		abi:      .sysv
		format:   .elf
		entry:    0x1000
		mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size, readable: true, executable: true }]
	}
}

fn test_shared_tail_and_inner_entry_are_extracted_at_a_fixed_point() {
	// f: inc eax; jmp tail. g: dec eax; test eax,eax; je inner; jmp tail.
	// tail: add eax,5. inner: add eax,7; ret.
	img := recovery_image([u8(0xff), 0xc0, 0xeb, 8, 0xff, 0xc8, 0x85, 0xc0, 0x74, 5, 0xeb, 0, 0x83,
		0xc0, 5, 0x83, 0xc0, 7, 0xc3])
	p := discover(&img, &Options{ extra_entries: [u64(0x1000), 0x1004], gap_scan: false, pointer_scan: false })!
	assert p.functions.map(it.address) == [u64(0x1000), 0x1004, 0x100c, 0x100f]
	assert p.functions[2].source == 'shared tail'
	assert p.functions[2].confidence == .medium
	assert p.functions[0].blocks[0].end == .tail_call
	assert p.functions[2].blocks[0].end == .tail_call
	callers := p.callers(2)
	assert callers == [CallEdge{ caller: 0, callee: 2, tail: true },
		CallEdge{ caller: 1, callee: 2, tail: true }]
	q := discover(&img, &Options{ extra_entries: [u64(0x1004), 0x1000], gap_scan: false, pointer_scan: false })!
	assert p.fingerprint() == q.fingerprint()
}

fn test_new_call_target_splits_previously_explored_function() {
	img := recovery_image([u8(0xff), 0xc0, 0x83, 0xc0, 2, 0xc3, 0xe8, 0xf7, 0xff, 0xff, 0xff, 0xc3])
	p := discover(&img, &Options{ extra_entries: [u64(0x1000), 0x1006], gap_scan: false, pointer_scan: false })!
	assert p.functions.map(it.address) == [u64(0x1000), 0x1002, 0x1006]
	assert p.functions[0].size == 2
	assert p.functions[0].blocks[0].end == .tail_call
	assert p.functions[1].evidence == .strong
	assert p.callers(1).len == 2
}

fn test_nop_aligned_elf_leaf_is_discovered_from_a_backward_tail_jump() {
	// RET and linker padding, an otherwise unreferenced leaf at 0x1010,
	// more padding, then the entry at 0x1020, which jumps to the leaf.
	mut code := [u8(0xc3)]
	code << []u8{len: 15, init: 0x90}
	code << [u8(0x89), 0xf8, 0xc3]
	code << []u8{len: 13, init: 0x90}
	code << [u8(0xeb), 0xee]
	mut img := recovery_image(code.clone())
	img.entry = 0x1020
	options := Options{ gap_scan: false, pointer_scan: false }
	p := discover(&img, &options)!
	assert p.functions.map(it.address) == [u64(0x1010), 0x1020]
	assert p.functions[0].source == 'tail target (likely)'
	assert p.functions[1].blocks[0].end == .tail_call
	assert p.callers(0) == [CallEdge{ caller: 1, callee: 0, tail: true }]

	// An ordinary conditional backward branch keeps both paths in the caller.
	code[32] = 0x74
	code << u8(0xc3)
	mut conditional := recovery_image(code)
	conditional.entry = 0x1020
	q := discover(&conditional, &options)!
	assert q.functions.map(it.address) == [u64(0x1020)]
	assert q.functions[0].blocks[0].address == 0x1010
}

fn test_instruction_interior_target_remains_dangling() {
	// je one byte into mov eax,0x12345678, while fallthrough decodes the mov.
	img := recovery_image([u8(0x85), 0xff, 0x74, 1, 0xb8, 0x78, 0x56, 0x34, 0x12, 0xc3])
	p := discover(&img, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
	assert p.functions.len == 1
	assert p.functions[0].dangling
	assert p.functions[0].blocks.len == 2
	assert p.functions[0].blocks[0].edges[0].target == 0x1005
	assert p.functions[0].blocks[1].address == 0x1004
}

fn test_noreturn_propagates_and_reexplores_earlier_callers() {
	// f calls g then returns; g calls h then returns; h has ud2.
	img := recovery_image([u8(0xe8), 1, 0, 0, 0, 0xc3, 0xe8, 1, 0, 0, 0, 0xc3, 0x0f, 0x0b])
	p := discover(&img, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
	assert p.functions.len == 3
	for f in p.functions {
		assert f.noreturn
	}
	assert p.functions[0].instructions.len == 1
	assert p.functions[1].instructions.len == 1
	assert p.functions[0].blocks[0].end == .noreturn
	assert p.stats.noreturn_functions == 3
}

fn test_breakpoint_and_unwind_handlers_prevent_false_noreturn_proofs() {
	for code in [[u8(0xcc)], [u8(0xf4)]] {
		img := recovery_image(code.clone())
		p := discover(&img, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
		assert !p.functions[0].noreturn
	}
	mut img := recovery_image([u8(0x0f), 0x0b])
	img.functions << image.FunctionHint{ address: 0x1000, size: 2, source: 'eh_frame', lsda: true }
	p := discover(&img, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
	assert !p.functions[0].noreturn
}

fn test_pointer_tail_calls_require_released_and_known_frame() {
	for i, code in [[u8(0x48), 0x8b, 0x47, 0x10, 0xff, 0xe0], [u8(0x53), 0xff, 0xe0],
		[u8(0x48), 0x83, 0xe4, 0xf0, 0xff, 0xe0],
		[u8(0x55), 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xe0, 0x48, 0x8b, 7, 0xc9, 0xff, 0xe0]] {
		img := recovery_image(code.clone())
		p := discover(&img, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
		assert p.functions[0].blocks.last().end == if i in [0, 3] {
			End.tail_call
		} else {
			End.indirect_jump
		}
		assert !p.functions[0].noreturn
	}
}

fn test_scratch_epilogue_and_call_clobber_depth() {
	// sub rsp,0x50; lea r11,[rsp+0x50]; mov rsp,r11; jmp rax.
	img := recovery_image([u8(0x48), 0x83, 0xec, 0x50, 0x4c, 0x8d, 0x5c, 0x24, 0x50, 0x4c, 0x89,
		0xdc, 0xff, 0xe0])
	p := discover(&img, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
	assert p.functions[0].blocks[0].stack_depth == 0
	assert p.functions[0].blocks[0].end == .tail_call
	clobbered := recovery_image([u8(0x48), 0x83, 0xec, 0x50, 0x4c, 0x8d, 0x5c, 0x24, 0x50, 0xff,
		0xd0, 0x4c, 0x89, 0xdc, 0xff, 0xe0])
	q := discover(&clobbered, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
	assert q.functions[0].blocks[0].stack_depth == unknown_depth
	assert q.functions[0].blocks[0].end == .indirect_jump
}

fn test_on_frame_weak_unwind_fragment_merges_into_its_only_owner() {
	// push rbx; jmp fragment; int3; fragment: pop rbx; ret.
	mut img := recovery_image([u8(0x53), 0xeb, 1, 0xcc, 0x5b, 0xc3])
	img.functions << image.FunctionHint{ address: 0x1004, size: 2, source: 'pdata' }
	p := discover(&img, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
	assert p.functions.len == 1
	assert p.functions[0].blocks.len == 2
	assert p.functions[0].blocks[1].stack_depth == 0
	assert p.stats.merged_fragments == 1
}

fn test_named_fragment_and_address_taken_fragment_stay_functions() {
	mut named := recovery_image([u8(0x53), 0xeb, 1, 0xcc, 0x5b, 0xc3])
	named.symbols << image.Symbol{ name: 'fragment', address: 0x1004, size: 2, kind: .function }
	p := discover(&named, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
	assert p.functions.len == 2
	mut taken := recovery_image([u8(0x53), 0xeb, 1, 0xcc, 0x5b, 0xc3])
	taken.functions << image.FunctionHint{ address: 0x1004, size: 2, source: 'pdata' }
	taken.pointers << image.PointerSlot{ slot: 0x2000, target: 0x1004 }
	q := discover(&taken, &Options{ extra_entries: []u64{}, gap_scan: false, pointer_scan: false })!
	assert q.functions.len == 2
}

fn test_code_only_skips_function_symbols_and_unwind_hints() {
	mut img := recovery_image([u8(0xc3), 0xcc, 0xc3, 0xcc, 0xc3])
	img.symbols << image.Symbol{ name: 'symbol', address: 0x1002, kind: .function }
	img.functions << image.FunctionHint{ address: 0x1004, source: 'pdata' }
	p := discover(&img, &Options{ use_hints: false, gap_scan: false, pointer_scan: false })!
	assert p.functions.len == 1
}

fn test_data_boundary_cannot_be_decoded_as_code() {
	img := recovery_image([u8(0x90), 0xb8, 1, 0, 0, 0, 0xc3])
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, data_ranges: [CodeRange{ start: 0x1001, end: 0x1006 }] })!
	assert p.functions[0].instructions.len == 1
	assert p.functions[0].unknown_flow
	assert p.functions[0].diagnostics.any(it.contains('code runs into data'))
}

fn test_gap_stage_finds_unreferenced_code_and_preserves_hinted_ranges() {
	mut img := recovery_image([u8(0xc3), 0xcc, 0xcc, 0x90, 0xb8, 7, 0, 0, 0, 0xc3, 0xcc])
	p := discover(&img, &Options{ gap_scan: true, pointer_scan: false })!
	assert p.functions.map(it.address) == [u64(0x1000), 0x1004]
	assert p.functions[1].confidence == .low
	img.functions << image.FunctionHint{ address: 0x1000, size: 11, source: 'eh_frame' }
	q := discover(&img, &Options{ gap_scan: true, pointer_scan: false })!
	assert q.functions.len == 1
	assert q.stats.bytes_unreached > 0
}
