module image

fn eh_put(mut bytes []u8, offset int, value u32) {
	for i in 0 .. 4 { bytes[offset + i] = u8(value >> (8 * i)) }
}

fn eh_image(broken bool) Image {
	base := u64(0x140000000)
	mut bytes := []u8{len: 0x1400}
	for i, rva in [u32(0x1000), 0x1100, 0x1200, 0x1300, 0x1400] {
		eh_put(mut bytes, 0x1000 + i * 12, rva)
		eh_put(mut bytes, 0x1004 + i * 12, rva + 0x40)
		unwind := [u32(0x5000), 0x5010, 0x5020, 0x5060, 0x5070][i]
		eh_put(mut bytes, 0x1008 + i * 12, unwind)
	}
	for i, offset in [0, 0x10, 0x20, 0x60, 0x70] {
		bytes[0x1100 + offset] = 9
		eh_put(mut bytes, 0x1104 + offset, [u32(0x1f00), 0x1f10, 0x1f20, 0x1f30, 0x1f00][i])
		eh_put(mut bytes, 0x1108 + offset, [u32(0x5100), 0x5200, 2, 0x48, 0x1000][i])
	}
	for i, word in [u32(0x1200), 0x1210, 0x1850, 0x1210, 0x1200, 0x1220, 0x1860, 0] {
		eh_put(mut bytes, 0x112c + i * 4, word)
	}
	bytes[0x1200] = 0x18
	for i, word in [u32(0x5140), 0x5160, 0x5180] { eh_put(mut bytes, 0x1201 + i * 4, word) }
	bytes[0x1240] = 4
	bytes[0x1241] = 2
	eh_put(mut bytes, 0x1242, 0x1820)
	bytes[0x1246] = 0x40
	bytes[0x1247] = 6
	eh_put(mut bytes, 0x1248, 0x1810)
	bytes[0x1260] = 2
	bytes[0x1263] = 2
	eh_put(mut bytes, 0x1264, 0x5170)
	bytes[0x1270] = 2
	eh_put(mut bytes, 0x1272, 0x1800)
	bytes[0x1280] = 4
	bytes[0x1281] = 0x20
	bytes[0x1282] = 2
	bytes[0x1283] = 0x20
	for i, word in [u32(0x19930522), 1, 0x5240, 1, 0x5250] {
		eh_put(mut bytes, 0x1300 + i * 4, word)
	}
	eh_put(mut bytes, 0x1340, 0xffffffff)
	eh_put(mut bytes, 0x1344, 0x1840)
	for i, word in [u32(0), 0, 1, 1, 0x5270] { eh_put(mut bytes, 0x1350 + i * 4, word) }
	eh_put(mut bytes, 0x137c, 0x1830)
	eh_put(mut bytes, 0x1380, 0x38)
	mut img := Image{
		data:       bytes
		format:     .pe
		arch:       .x86_64
		abi:        .win64
		image_base: base
		mappings:   [
			Mapping{ va: base + 0x1000, size: 0x1000, file_size: 0x1000, readable: true, executable: true },
			Mapping{ va: base + 0x4000, size: 0x100, file_offset: 0x1000, file_size: 0x100, readable: true },
			Mapping{ va: base + 0x5000, size: 0x300, file_offset: 0x1100, file_size: 0x300, readable: true },
		]
	}
	pe_pdata(mut img, PeDirectory{
		address: base + 0x4000
		size:    if broken {
			u64(60)
		} else {
			u64(48)
		}
	}) or { panic(err) }
	return img
}

fn test_msvc_fh3_fh4_and_seh_funclets_follow_all_records() {
	img := eh_image(false)
	assert img.exception_handlers.len == 3
	assert img.exception_handlers[0].kind == .cxx_fh4
	assert img.exception_handlers[1].kind == .cxx_fh3
	assert img.exception_handlers[2].kind == .seh
	assert img.funclets.len == 6
	for i, rva in [u64(0x1800), 0x1810, 0x1830, 0x1840, 0x1850, 0x1860] {
		assert img.funclets[i].address == img.image_base + rva
	}
	assert img.funclets[0].kind == .catch_block && img.funclets[0].parent == img.image_base + 0x1000
	assert img.funclets[1].kind == .unwind
	assert img.funclets[4].kind == .seh_filter
	assert img.funclets[5].kind == .seh_finally
	broken := eh_image(true)
	assert broken.exception_handlers.len == 2
	for funclet in broken.funclets {
		assert funclet.parent != broken.image_base + 0x1000
	}
}

fn test_msvc_compressed_integers_counts_and_truncations() {
	img := Image{ data: [u8(2), 5, 1, 15, 0x78, 0x56, 0x34, 0x12], mappings: [Mapping{ va: 0x1000, size: 8, file_size: 8, readable: true }] }
	mut reader := EhReader{ budget: 100 }
	mut cursor := EhCursor{ address: 0x1000 }
	assert (reader.compressed(&img, mut cursor) or { panic(err) }) == 1
	assert (reader.compressed(&img, mut cursor) or { panic(err) }) == 65
	assert (reader.compressed(&img, mut cursor) or { panic(err) }) == 0x12345678
	if _ := reader.compressed(&img, mut cursor) {
		assert false
	}
	mut too_large := EhCursor{ address: 0x1003 }
	if _ := reader.count(&img, mut too_large) {
		assert false
	}
	mut exhausted := EhReader{}
	mut start := EhCursor{ address: 0x1000 }
	if _ := exhausted.compressed(&img, mut start) {
		assert false
	}
}

fn test_compiler_family_evidence_requires_a_real_rich_header() {
	key := u32(0x12345678)
	mut bytes := []u8{len: 0x60}
	eh_put(mut bytes, 0x3c, 0x60)
	eh_put(mut bytes, 0x40, u32(0x536e6144) ^ key)
	eh_put(mut bytes, 0x58, 0x68636952)
	eh_put(mut bytes, 0x5c, key)
	assert has_rich_header(&bytes)
	eh_put(mut bytes, 0x40, 0)
	assert !has_rich_header(&bytes)
	gnu := Image{ format: .pe, libraries: ['libgcc_s_seh-1.dll'] }
	msvc := Image{ format: .pe, libraries: ['vcruntime140.dll'] }
	assert identify_toolchain(&gnu).compiler == .gnu
	assert identify_toolchain(&msvc).compiler == .msvc
	data := 'xxGGCC: (GNU) 14'.bytes()
	needle := 'GCC: ('
	assert contains_bytes(&data, 0, data.len, &needle)
}

fn arm64_eh_records(malformed bool) Image {
	base := u64(0x140000000)
	mut bytes := []u8{len: 0x500}
	// A parent and its catch both refer to the same FH3 function info. A
	// different language handler owns an SEH filter for the third function.
	for i, start in [u32(0x1000), 0x1040, 0x1080] {
		eh_put(mut bytes, 0x200 + i * 8, start)
		eh_put(mut bytes, 0x204 + i * 8, 0x2100 + u32(i * 16))
		at := 0x300 + i * 16
		eh_put(mut bytes, at, 16 | (1 << 20) | (1 << 21) | (1 << 27))
		eh_put(mut bytes, at + 4, 0xe4)
		eh_put(mut bytes, at + 8, if i == 2 { u32(0x1150) } else { u32(0x1140) })
		eh_put(mut bytes, at + 12, if i == 2 { u32(1) } else { u32(0x2140) })
	}
	for i, word in [u32(0x1080), 0x1090, 0x1120, 0x1098] {
		eh_put(mut bytes, 0x330 + i * 4, word)
	}
	for i, word in [u32(0x19930522), 2, 0x2160, 1, 0x2170] {
		eh_put(mut bytes, 0x340 + i * 4, word)
	}
	eh_put(mut bytes, 0x364, 0x1100)
	eh_put(mut bytes, 0x37c, 1)
	eh_put(mut bytes, 0x380, 0x2190)
	eh_put(mut bytes, 0x39c, if malformed { u32(0x1041) } else { u32(0x1040) })
	mut img := Image{
		data:       bytes
		format:     .pe
		arch:       .aarch64
		abi:        .windows_arm64
		image_base: base
		mappings:   [
			Mapping{ va: base + 0x1000, size: 0x200, file_size: 0x200, readable: true, executable: true },
			Mapping{ va: base + 0x2000, size: 0x300, file_offset: 0x200, file_size: 0x300, readable: true },
		]
	}
	pe_pdata(mut img, PeDirectory{ address: base + 0x2000, size: 24 }) or { panic(err) }
	return img
}

fn test_arm64_fh3_shared_records_and_seh_recover_distinct_parents() {
	img := arm64_eh_records(false)
	assert img.exception_handlers.len == 2
	assert img.exception_handlers[0].kind == .cxx_fh3
	assert img.exception_handlers[1].kind == .seh
	assert img.funclets == [
		Funclet{ address: img.image_base + 0x1040, parent: img.image_base + 0x1000, kind: .catch_block },
		Funclet{ address: img.image_base + 0x1100, parent: img.image_base + 0x1000, kind: .unwind },
		Funclet{ address: img.image_base + 0x1120, parent: img.image_base + 0x1080, kind: .seh_filter },
	]
	broken := arm64_eh_records(true)
	assert broken.exception_handlers.len == 1 && broken.exception_handlers[0].kind == .seh
	assert broken.funclets.len == 1
}
