// vtest vflags: -ownership
module image

fn arm64_put(mut data []u8, off int, value u64, size int) {
	for i in 0 .. size { data[off + i] = u8(value >> (8 * i)) }
}

fn arm64_elf_bytes() []u8 {
	mut data := []u8{len: 256}
	arm64_put(mut data, 0, 0x464c457f, 4)
	data[4] = 2
	data[5] = 1
	data[6] = 1
	arm64_put(mut data, 16, 2, 2)
	arm64_put(mut data, 18, 183, 2)
	arm64_put(mut data, 20, 1, 4)
	arm64_put(mut data, 24, 0x400080, 8)
	arm64_put(mut data, 32, 64, 8)
	arm64_put(mut data, 52, 64, 2)
	arm64_put(mut data, 54, 56, 2)
	arm64_put(mut data, 56, 1, 2)
	arm64_put(mut data, 58, 64, 2)
	arm64_put(mut data, 64, 1, 4)
	arm64_put(mut data, 68, 5, 4)
	arm64_put(mut data, 80, 0x400000, 8)
	arm64_put(mut data, 96, 256, 8)
	arm64_put(mut data, 104, 256, 8)
	arm64_put(mut data, 112, 4096, 8)
	arm64_put(mut data, 128, 0xd65f03c0, 4)
	return data
}

fn test_arm64_elf_machine_and_mapping() {
	img := parse(arm64_elf_bytes())!
	assert img.arch == .aarch64
	assert img.abi == .aapcs64
	assert img.entry == 0x400080
	assert img.read_u32(img.entry)? == 0xd65f03c0
	mut other := arm64_elf_bytes()
	arm64_put(mut other, 18, 40, 2)
	if _ := parse(other) {
		assert false, 'ELF32 ARM machine accepted as AArch64'
	}
}

fn test_arm64_elf_relocations_keep_architecture_specific_numbers() {
	mut data := []u8{len: 0x800}
	for index, kind in [u64(1027), 1032, (u64(1) << 32) | 1026, (u64(2) << 32) | 257] {
		arm64_put(mut data, index * 24, 0x1400 + u64(index * 8), 8)
		arm64_put(mut data, index * 24 + 8, kind, 8)
		arm64_put(mut data, index * 24 + 16, if index < 2 {
			u64(0x1300 + index * 4)
		} else {
			u64(0)
		}, 8)
	}
	arm64_put(mut data, 0x118, 1, 4)
	data[0x11c] = 0x12
	arm64_put(mut data, 0x130, 6, 4)
	data[0x134] = 0x12
	arm64_put(mut data, 0x136, 1, 2)
	arm64_put(mut data, 0x138, 0x1320, 8)
	for i, byte in '\x00puts\x00local\x00'.bytes() { data[0x200 + i] = byte }
	mut img := Image{ data: data, arch: .aarch64, abi: .aapcs64, mappings: [Mapping{ va: 0x1000, size: 0x800, file_size: 0x800, readable: true, executable: true }] }
	elf_relocations(mut img, 0x1000, 96, ElfSymbols{ offset: 0x100, count: 3, strings: 0x200, string_size: 12 }, &ElfVersions{})!
	assert img.pointers.len == 3
	assert img.pointers[0] == PointerSlot{ slot: 0x1400, target: 0x1300 }
	assert img.pointers[1] == PointerSlot{ slot: 0x1408, target: 0x1304, ifunc: true }
	assert img.pointers[2] == PointerSlot{ slot: 0x1418, target: 0x1320 }
	assert img.imports.len == 1 && img.imports[0].name == 'puts' && img.imports[0].slot == 0x1410
	assert img.functions.len == 1 && img.functions[0].address == 0x1304
}

fn arm64_plt(words []u32) Image {
	mut data := []u8{len: words.len * 4}
	for i, word in words { arm64_put(mut data, i * 4, word, 4) }
	mut img := Image{ data: data, arch: .aarch64, mappings: [Mapping{ va: 0x1000, size: u64(words.len * 4), file_size: u64(words.len * 4), readable: true, executable: true }], imports: [Import{ name: 'puts', slot: 0x4008 }] }
	elf_scan_plt(mut img, 0x1000, u64(words.len * 4))
	return img
}

fn test_arm64_plt_uses_actual_import_slot_and_branch_register() {
	// adrp x16,0x4000; ldr x17,[x16,#8]; add x16,x16,#8; br x17
	img := arm64_plt([u32(0xf0000010), 0xf9400611, 0x91002210, 0xd61f0220])
	assert img.imports[0].stub == 0x1000
	assert img.import_stubs[0x1000] == 0x4008
	bti := arm64_plt([u32(0xd503245f), 0xf0000010, 0xf9400611, 0x91002210, 0xd61f0220])
	assert bti.imports[0].stub == 0x1000
	bad := arm64_plt([u32(0xf0000010), 0xf9400611, 0x91002210, 0xd61f0200])
	assert bad.import_stubs.len == 0
	truncated := arm64_plt([u32(0xf0000010), 0xf9400611])
	assert truncated.import_stubs.len == 0
}

fn arm64_pe_bytes() []u8 {
	mut data := []u8{len: 1024}
	arm64_put(mut data, 0, 0x5a4d, 2)
	arm64_put(mut data, 0x3c, 0x80, 4)
	arm64_put(mut data, 0x80, 0x4550, 4)
	arm64_put(mut data, 0x84, 0xaa64, 2)
	arm64_put(mut data, 0x86, 1, 2)
	arm64_put(mut data, 0x94, 0xf0, 2)
	arm64_put(mut data, 0x98, 0x20b, 2)
	arm64_put(mut data, 0xa8, 0x1000, 4)
	arm64_put(mut data, 0xb0, 0x140000000, 8)
	arm64_put(mut data, 0xb8, 0x1000, 4)
	arm64_put(mut data, 0xd4, 0x200, 4)
	arm64_put(mut data, 0x104, 16, 4)
	arm64_put(mut data, 0x120, 0x1100, 4)
	arm64_put(mut data, 0x124, 16, 4)
	for i, c in '.text'.bytes() { data[0x188 + i] = c }
	arm64_put(mut data, 0x190, 0x200, 4)
	arm64_put(mut data, 0x194, 0x1000, 4)
	arm64_put(mut data, 0x198, 0x200, 4)
	arm64_put(mut data, 0x19c, 0x200, 4)
	arm64_put(mut data, 0x1ac, 0x60000020, 4)
	arm64_put(mut data, 0x200, 0xa9bf7bfd, 4)
	arm64_put(mut data, 0x204, 0xa8c17bfd, 4)
	arm64_put(mut data, 0x208, 0xd65f03c0, 4)
	arm64_put(mut data, 0x300, 0x1000, 4)
	arm64_put(mut data, 0x304, 1 | (3 << 2) | (1 << 23), 4)
	arm64_put(mut data, 0x308, 0x1040, 4)
	arm64_put(mut data, 0x30c, 0x1180, 4)
	arm64_put(mut data, 0x380, 5 | (1 << 21) | (1 << 27), 4)
	arm64_put(mut data, 0x384, 0xe4e181, 4)
	return data
}

fn test_arm64_pe_packed_and_xdata_ranges() {
	img := parse(arm64_pe_bytes())!
	assert img.arch == .aarch64 && img.abi == .windows_arm64
	assert img.warnings.len == 0
	mut packed := false
	mut xdata := false
	for hint in img.functions {
		if hint.source != 'pdata' { continue }
		if hint.address == 0x140001000 {
			packed = true
			assert hint.size == 12 && hint.frame_depth == 16 && hint.prologue_offset == 4
		}
		if hint.address == 0x140001040 {
			xdata = true
			assert hint.size == 20
			assert hint.unwind_record == 0x140001180
			assert hint.frame_depth == 16 && hint.prologue_offset == 8
		}
	}
	assert packed && xdata
	summary := img.arm64_unwind_summary(0x140001040)?
	assert summary.prologue_bytes == 8 && summary.epilogues == [u64(0x140001048)]
	packed_plan := img.arm64_unwind_plan(0x140001000, 0x140001004)!
	assert packed_plan.phase == .epilogue && packed_plan.steps[0].advance == 16
}

fn test_arm64_pe_bad_exception_records_are_diagnostics() {
	mut data := arm64_pe_bytes()
	arm64_put(mut data, 0x124, 15, 4)
	img := parse(data)!
	assert img.warnings.any(it.contains('ARM64 PE exception table'))
	mut cyclic := arm64_pe_bytes()
	arm64_put(mut cyclic, 0x304, 0x1103, 4)
	other := parse(cyclic)!
	assert other.warnings.any(it.contains('cyclic ARM64 PE unwind'))
}

fn test_arm64_xdata_depth_with_phantom_prologue_and_invalid_codes() {
	scopes := []u32{}
	code := [u8(0xe5), 0xe1, 0x91, 0x22, 0xe4]
	fragment := arm64_xdata_unwind(&code, &scopes, none, 16)?
	assert fragment.fragment && fragment.prologue == 0 && fragment.frame_depth()? == 160
	add := [u8(0xe0), 0, 1, 0, 0xe4]
	ordinary := arm64_xdata_unwind(&add, &scopes, none, 16)?
	assert !ordinary.fragment && ordinary.prologue == 4 && ordinary.frame_depth()? == 4096
	for invalid in [[u8(0xe0), 0], [u8(0xe6), 0xe4], [u8(0xdf), 1, 0xe4], [u8(0xe5), 0xe5, 0xe4],
		[u8(0x01)]] {
		if invalid_record := arm64_xdata_unwind(&invalid, &scopes, none, 16) {
			assert invalid_record.frame_depth() == none
		}
	}
}
