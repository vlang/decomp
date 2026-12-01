// SPDX-License-Identifier: MIT
// Adapted fd-discover/tests/rules.rs table-proof regressions.
module discover

import image
import encoding.hex

fn table_fixture(code []u8, targets []u64, relative bool, writable bool) image.Image {
	mut data := []u8{len: 0x1100}
	for i in 0 .. 0x100 { data[i] = 0xcc }
	for i, byte in code { data[i] = byte }
	for offset in [0x80, 0x88, 0x90, 0x98, 0xa0] {
		data[offset] = 0xb8
		data[offset + 1] = u8(offset)
		data[offset + 5] = 0xc3
	}
	size := if relative { 4 } else { 8 }
	for i, target in targets {
		value := if relative { target - u64(0x2000) } else { target }
		for byte in 0 .. size { data[0x1000 + i * size + byte] = u8(value >> (8 * byte)) }
	}
	return image.Image{
		data:     data
		arch:     .x86_64
		format:   .elf
		abi:      .sysv
		entry:    0x1000
		mappings: [
			image.Mapping{ va: 0x1000, size: 0x100, file_size: 0x100, readable: true, executable: true },
			image.Mapping{ va: 0x2000, size: 0x100, file_offset: 0x1000, file_size: 0x100, readable: true, writable: writable },
		]
	}
}

fn test_guarded_absolute_table_has_complete_ordered_proof() {
	// cmp edi,3; ja default; mov eax,edi; jmp qword [rax*8+0x2000]
	img := table_fixture([u8(0x83), 0xff, 3, 0x77, 0x7b, 0x89, 0xf8, 0xff, 0x24, 0xc5, 0, 0x20,
		0, 0], [u64(0x1080), 0x1088, 0x1090, 0x1098], false, false)
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert p.functions.len == 1
	f := &p.functions[0]
	assert f.tables.len == 1
	assert f.tables[0].bound_proven
	assert f.tables[0].targets == [u64(0x1080), 0x1088, 0x1090, 0x1098]
	assert f.tables[0].encoding == EntryEncoding{ size: 8 }
	assert f.tables[0].load == 0x1007
	assert f.tables[0].extents == [CodeRange{ start: 0x2000, end: 0x2020 }]
	assert f.blocks.len == 6
}

fn test_pic_signed_relative_table() {
	// cmp edi,3; ja default; mov eax,edi; lea rdx,[rip+0xff2];
	// movsxd rax,[rdx+rax*4]; add rax,rdx; jmp rax
	code := [u8(0x83), 0xff, 3, 0x77, 0x7b, 0x89, 0xf8, 0x48, 0x8d, 0x15, 0xf2, 0x0f, 0, 0, 0x48,
		0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0]
	img := table_fixture(code, [u64(0x1080), 0x1088, 0x1090, 0x1098], true, false)
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	t := &p.functions[0].tables[0]
	assert t.bound_proven
	assert t.encoding == EntryEncoding{ size: 4, signed: true, base: 0x2000 }
	assert t.targets == [u64(0x1080), 0x1088, 0x1090, 0x1098]
}

fn test_guard_bad_entry_and_writable_table_refute_the_whole_proof() {
	for writable in [false, true] {
		code := [u8(0x83), 0xff, 3, 0x77, 0x7b, 0x89, 0xf8, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0]
		targets := if writable {
			[u64(0x1080), 0x1088, 0x1090, 0x1098]
		} else {
			[u64(0x1080), 0x1088, 0x9999, 0x1098]
		}
		img := table_fixture(code, targets, false, writable)
		p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
		assert p.functions[0].tables.len == 0
		assert p.functions[0].unresolved_table_like == 1
	}
}

fn test_unproven_table_requires_three_entries_and_preserves_uncertainty() {
	img := table_fixture([u8(0x89), 0xf8, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0], [
		u64(0x1080),
		0x1088,
		0x1090,
		0x1098,
	], false, false)
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: true })!
	assert p.functions[0].tables.len == 1
	assert !p.functions[0].tables[0].bound_proven
	assert p.functions[0].tables[0].targets.len == 4
	assert p.functions[0].diagnostics.any(it.contains('dynamic fallback retained'))
	q := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert q.functions[0].tables.len == 0
	short := table_fixture([u8(0x89), 0xf8, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0], [
		u64(0x1080),
		0x1088,
	], false, false)
	r := discover(&short, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: true })!
	assert r.functions[0].tables.len == 0
}

fn test_unbounded_table_that_fills_the_scan_limit_stays_unproven() {
	// mov eax,edi; jmp [rax*8+0x2000]. Every scanned entry is valid, but
	// the register can address entries beyond the discovery scan limit.
	mut img := table_fixture([u8(0x89), 0xf8, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0], [],
		false, false)
	img.data << []u8{len: 0x2_000 - 0x100}
	img.mappings[1] = image.Mapping{ va: 0x2000, size: 0x2000, file_size: 0x2000, file_offset: 0x1000, readable: true }
	for i in 0 .. 1024 {
		img.data[0x1000 + i * 8] = 0x80
		img.data[0x1001 + i * 8] = 0x10
	}
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: true })!
	assert p.functions[0].tables.len == 1
	assert p.functions[0].tables[0].targets.len == 1024
	assert !p.functions[0].tables[0].bound_proven
}

fn test_low_mask_and_exclusive_guard_bounds() {
	mask := table_fixture([u8(0x83), 0xe7, 3, 0xff, 0x24, 0xfd, 0, 0x20, 0, 0], [
		u64(0x1080),
		0x1088,
		0x1090,
		0x1098,
	], false, false)
	p := discover(&mask, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1 && p.functions[0].tables[0].bound_proven
	exclusive := table_fixture([u8(0x83), 0xff, 3, 0x73, 0x7b, 0x89, 0xf8, 0xff, 0x24, 0xc5, 0,
		0x20, 0, 0], [u64(0x1080), 0x1088, 0x1090, 0x1098], false, false)
	q := discover(&exclusive, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert q.functions[0].tables.len == 1 && q.functions[0].tables[0].targets.len == 3
}

fn test_low_half_guard_does_not_bound_unknown_high_half() {
	// A cmp of edi does not restrict all 64 bits of rdi.
	img := table_fixture([u8(0x83), 0xff, 3, 0x77, 0x7b, 0xff, 0x24, 0xfd, 0, 0x20, 0, 0], [
		u64(0x1080),
		0x1088,
		0x1090,
		0x1098,
	], false, false)
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 0
}

fn test_two_level_table_preserves_selector_order_and_both_extents() {
	// cmp edi,3; ja default; mov eax,edi; movzx eax,byte [rax+0x2040]; jmp [rax*8+0x2000]
	code := [u8(0x83), 0xff, 3, 0x77, 0x7b, 0x89, 0xf8, 0x0f, 0xb6, 0x80, 0x40, 0x20, 0, 0, 0xff,
		0x24, 0xc5, 0, 0x20, 0, 0]
	mut img := table_fixture(code, [u64(0x1080), 0x1088], false, false)
	for i, value in [u8(1), 0, 1, 0] { img.data[0x1040 + i] = value }
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	t := &p.functions[0].tables[0]
	assert t.targets == [u64(0x1088), 0x1080, 0x1088, 0x1080]
	assert t.load == 0x1007
	assert t.extents == [CodeRange{ start: 0x2000, end: 0x2010 },
		CodeRange{ start: 0x2040, end: 0x2044 }]
}

fn test_selector_store_load_proof_obeys_aliases() {
	// push rbp; mov rbp,rsp; mov [rbp-20],edi; cmp [rbp-20],3; ja default;
	// mov [rbp-32],esi; mov eax,[rbp-20]; jmp [rax*8+0x2000]
	code := [u8(0x55), 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xec, 0x83, 0x7d, 0xec, 3, 0x77, 0x73, 0x89,
		0x75, 0xe0, 0x8b, 0x45, 0xec, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0]
	img := table_fixture(code, [u64(0x1080), 0x1088, 0x1090, 0x1098], false, false)
	p := discover(&img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	assert p.functions[0].tables[0].bound_proven
	// cmp dword [rsi+4],3; ja default; mov [rdx],ecx; mov eax,[rsi+4]; jmp [...]
	alias_code := [u8(0x83), 0x7e, 4, 3, 0x77, 0x7a, 0x89, 0x0a, 0x8b, 0x46, 4, 0xff, 0x24, 0xc5,
		0, 0x20, 0, 0]
	alias_img := table_fixture(alias_code, [u64(0x1080), 0x1088, 0x1090, 0x1098], false, false)
	q := discover(&alias_img, &Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert q.functions[0].tables.len == 0
}

fn table_header(value string) []u8 { return hex.decode(value) or { panic(err) } }

fn test_final_graph_revalidation_replaces_initial_constant_dispatch() {
	// Source state-machine regression: only case0 is visible initially; its
	// back edge invalidates the constant proof and later enlarges the table.
	mut img := table_fixture(table_header('31d283fa030f87b5000000488d0dee0f0000486304914801c8ffe0'), [
		u64(0x1080),
		0x1090,
		0x10a0,
		0x10b0,
	], true, false)
	for i, offset in [0x80, 0x90, 0xa0, 0xb0] {
		img.data[offset] = 0xba
		for n in 0 .. 4 { img.data[offset + 1 + n] = u8(u32(i + 1) >> (n * 8)) }
		img.data[offset + 5] = 0xe9
		displacement := u32(i32(2 - offset - 10))
		for n in 0 .. 4 { img.data[offset + 6 + n] = u8(displacement >> (n * 8)) }
	}
	img.data[0xc0] = 0xc3
	p := discover(&img, &Options{ pointer_scan: false, gap_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	assert p.functions[0].tables[0].bound_proven
	assert p.functions[0].tables[0].targets == [u64(0x1080), 0x1090, 0x10a0, 0x10b0]
	assert !p.functions[0].tables_off
}

fn test_whole_function_must_facts_connect_low_guard_to_wide_index() {
	// mov edi,ecx; four conditional paths join; cmp edi,3; ja default;
	// jmp [rdi*8+table]. More than four predecessors require the must-analysis.
	mut img := table_fixture(table_header('89cff7c2010000007518f7c2020000007510f7c2040000007508f7c208000000750083ff030f8795000000ff24fd00200000'), [
		u64(0x1080),
		0x1088,
		0x1090,
		0x1098,
	], false, false)
	img.data[0xc0] = 0xc3
	p := discover(&img, &Options{ pointer_scan: false, gap_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	assert p.functions[0].tables[0].bound_proven
	assert p.functions[0].tables[0].targets.len == 4
}

fn test_two_level_dispatch_proves_every_incoming_guard_separately() {
	// If *rcx==10 the selector is 11; otherwise guard eax<=6. Both paths
	// reach the same two-level dispatch. Its exact bound is the longest prefix.
	mut img := table_fixture(table_header('8b118d420183fa0a750648ff4108eb0983f8060f87a700000048980fb68040200000ff24c500200000'), [
		u64(0x1080),
		0x1088,
		0x1090,
		0x1098,
	], false, false)
	selectors := [u8(0), 1, 1, 3, 2, 0, 3, 0, 0, 0, 0, 2]
	for i, value in selectors { img.data[0x1040 + i] = value }
	img.data[0xc0] = 0xc3
	p := discover(&img, &Options{ pointer_scan: false, gap_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	assert p.functions[0].tables[0].bound_proven
	assert p.functions[0].tables[0].targets == [u64(0x1080), 0x1088, 0x1088, 0x1098, 0x1090, 0x1080,
		0x1098, 0x1080, 0x1080, 0x1080, 0x1080, 0x1090]
}

fn test_low_half_guard_propagates_to_sign_extended_byte() {
	mut img := table_fixture(table_header('4c0fbe314183fe030f87b200000042ff24f500200000'), [
		u64(0x1080),
		0x1088,
		0x1090,
		0x1098,
	], false, false)
	img.data[0xc0] = 0xc3
	p := discover(&img, &Options{ pointer_scan: false, gap_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	assert p.functions[0].tables[0].bound_proven
	assert p.functions[0].tables[0].targets.len == 4
}
