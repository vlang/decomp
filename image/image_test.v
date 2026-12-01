// vtest vflags: -ownership
module image

import os

fn put16(mut bytes []u8, off int, value u16) {
	bytes[off] = u8(value)
	bytes[off + 1] = u8(value >> 8)
}

fn put32(mut bytes []u8, off int, value u32) {
	for i in 0 .. 4 { bytes[off + i] = u8(value >> (i * 8)) }
}

fn put64(mut bytes []u8, off int, value u64) {
	for i in 0 .. 8 { bytes[off + i] = u8(value >> (i * 8)) }
}

fn elf_fixture() []u8 {
	mut b := []u8{len: 256}
	put32(mut b, 0, 0x464c457f)
	b[4] = 2
	b[5] = 1
	b[6] = 1
	put16(mut b, 16, 2)
	put16(mut b, 18, 62)
	put32(mut b, 20, 1)
	put64(mut b, 24, 0x400080)
	put64(mut b, 32, 64)
	put16(mut b, 52, 64)
	put16(mut b, 54, 56)
	put16(mut b, 56, 1)
	put16(mut b, 58, 64)
	put32(mut b, 64, 1)
	put32(mut b, 68, 5)
	put64(mut b, 72, 0)
	put64(mut b, 80, 0x400000)
	put64(mut b, 96, 256)
	put64(mut b, 104, 272)
	put64(mut b, 112, 4096)
	b[128] = 0xb8
	b[129] = 42
	b[133] = 0xc3
	return b
}

fn pe_fixture() []u8 {
	mut b := []u8{len: 1024}
	put16(mut b, 0, 0x5a4d)
	put32(mut b, 0x3c, 0x80)
	put32(mut b, 0x80, 0x4550)
	put16(mut b, 0x84, 0x8664)
	put16(mut b, 0x86, 1)
	put16(mut b, 0x94, 0xf0)
	put16(mut b, 0x98, 0x20b)
	put32(mut b, 0xa8, 0x1000)
	put64(mut b, 0xb0, 0x140000000)
	put32(mut b, 0xb8, 0x1000)
	put32(mut b, 0xd4, 0x200)
	put32(mut b, 0x104, 16)
	for i, c in '.text'.bytes() { b[0x188 + i] = c }
	put32(mut b, 0x190, 0x210)
	put32(mut b, 0x194, 0x1000)
	put32(mut b, 0x198, 0x200)
	put32(mut b, 0x19c, 0x200)
	put32(mut b, 0x1ac, 0x60000020)
	b[0x200] = 0xc3
	return b
}

fn macho_fixture() []u8 {
	mut b := []u8{len: 256}
	put32(mut b, 0, 0xfeedfacf)
	put32(mut b, 4, 0x0100000c)
	put32(mut b, 12, 2)
	put32(mut b, 16, 2)
	put32(mut b, 20, 96)
	put32(mut b, 32, 0x19)
	put32(mut b, 36, 72)
	for i, c in '__TEXT'.bytes() { b[40 + i] = c }
	put64(mut b, 56, 0x100000000)
	put64(mut b, 64, 256)
	put64(mut b, 80, 256)
	put32(mut b, 92, 5)
	put32(mut b, 104, 0x80000028)
	put32(mut b, 108, 24)
	put64(mut b, 112, 128)
	put32(mut b, 128, 0xd65f03c0)
	return b
}

fn test_elf_mapping_zero_fill_and_bounds() {
	img := parse(elf_fixture()) or { panic(err) }
	assert img.format == .elf
	assert img.arch == .x86_64
	assert img.entry == 0x400080
	assert img.functions.len == 1
	assert img.is_executable(img.entry)
	assert img.file_offset(0x400080)? == 128
	assert img.file_offset(0x400100) == none
	assert img.read_u8(0x400100)? == 0
	assert img.read_u64(0x400108)? == 0
	assert img.read_u8(0x400110) == none
	bytes := img.bytes_at(0x4000fc, 8) or { panic(err) }
	assert bytes.len == 8
	assert bytes == []u8{len: 8}
	if _ := img.bytes_at(0x400108, 16) {
		assert false, 'read crossed unmapped memory'
	}
	if _ := img.bytes_at(~u64(0), 8) {
		assert false, 'overflowing read was accepted'
	}
}

fn test_pe_mapping_entry_and_bss() {
	img := parse(pe_fixture()) or { panic(err) }
	assert img.format == .pe
	assert img.abi == .win64
	assert img.entry == 0x140001000
	assert img.sections[0].name == '.text'
	assert img.read_u8(img.entry)? == 0xc3
	assert img.file_offset(img.entry)? == 512
	assert img.read_u64(0x140001208)? == 0
	assert img.read_u8(0x140001210) == none
}

fn test_macho_metadata() {
	img := parse(macho_fixture()) or { panic(err) }
	assert img.format == .macho
	assert img.arch == .aarch64
	assert img.entry == 0x100000080
	assert img.read_u32(img.entry)? == 0xd65f03c0
	assert img.mappings.len == 1
}

fn test_macho_constants_in_executable_segment_are_data() {
	header := macho_fixture()
	mut bytes := header[..104].clone()
	bytes << []u8{len: 280}
	put32(mut bytes, 20, 256)
	put32(mut bytes, 36, 232)
	put64(mut bytes, 64, u64(bytes.len))
	put64(mut bytes, 80, u64(bytes.len))
	put32(mut bytes, 96, 2)
	for i, c in '__text'.bytes() { bytes[104 + i] = c }
	put64(mut bytes, 136, 0x100000120)
	put64(mut bytes, 144, 4)
	put32(mut bytes, 152, 0x120)
	put32(mut bytes, 168, 0x80000400)
	for i, c in '__const'.bytes() { bytes[184 + i] = c }
	put64(mut bytes, 216, 0x100000124)
	put64(mut bytes, 224, 4)
	put32(mut bytes, 232, 0x124)
	put32(mut bytes, 264, 0x80000028)
	put32(mut bytes, 268, 24)
	put64(mut bytes, 272, 0x120)
	put32(mut bytes, 0x120, 0xd65f03c0)
	put32(mut bytes, 0x124, 0xd65f03c0)
	img := parse(bytes)!
	assert img.is_executable(img.entry)
	assert !img.is_executable(img.entry + 4)
	assert img.read_u32(img.entry + 4)? == 0xd65f03c0
}

fn test_truncated_headers_do_not_panic() {
	elf := elf_fixture()
	pe := pe_fixture()
	macho := macho_fixture()
	for size in 0 .. elf.len {
		if img := parse(elf[..size].clone()) {
			assert img.format == .elf
		}
	}
	for size in 0 .. pe.len {
		if img := parse(pe[..size].clone()) {
			assert img.format == .pe
		}
	}
	for size in 0 .. macho.len {
		if img := parse(macho[..size].clone()) {
			assert img.format == .macho
		}
	}
}

fn test_malformed_counts_and_overflow_are_errors() {
	mut elf := elf_fixture()
	put64(mut elf, 32, ~u64(0) - 7)
	if _ := parse(elf) {
		assert false, 'overflowing ELF phoff accepted'
	}
	mut pe := pe_fixture()
	put32(mut pe, 0x3c, 0xfffffff0)
	if _ := parse(pe) {
		assert false, 'overflowing PE header offset accepted'
	}
	mut macho := macho_fixture()
	put32(mut macho, 20, 0xffffffff)
	if _ := parse(macho) {
		assert false, 'overflowing Mach-O command size accepted'
	}
}

fn test_leb128_overflow_is_rejected() {
	bytes := [u8(0xff), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]
	mut cursor := Cursor{}
	if _ := uleb(&bytes, mut cursor, u64(bytes.len)) {
		assert false, 'ULEB128 overflow was accepted'
	}
}

fn test_real_host_elf_has_unwind_ranges() {
	$if linux {
		// The V test executable itself gives the test a real ELF without a
		// downloaded fixture or dependency on a particular system utility.
		img := open(os.executable()) or { panic(err) }
		assert img.format == .elf
		assert img.sections.len > 0
		assert img.functions.len > 1
		assert img.entry != 0
		assert img.is_executable(img.entry)
		mut found := false
		for hint in img.functions {
			if hint.source == 'eh_frame' {
				found = true
				break
			}
		}
		assert found, 'expected EH frame ranges from the host executable'
		mut versioned := false
		for item in img.imports {
			if item.library == 'libc.so.6' && item.version.starts_with('GLIBC_') {
				versioned = true
			}
		}
		assert versioned, 'expected versioned libc import identity from the host executable'
	}
}

fn elf_version_fixture() ([]u8, ElfSymbols, map[u64]u64) {
	strings := '\x00libc.so.6\x00GLIBC_2.2.5\x00GLIBC_2.34\x00libplugin.so.1\x00PLUGIN_1.0\x00malloc\x00'
	mut bytes := []u8{len: 0x400}
	for i, byte in strings.bytes() { bytes[i] = byte }
	libc := u32(strings.index('libc.so.6') or { panic('missing fixture value') })
	glibc_old := u32(strings.index('GLIBC_2.2.5') or { panic('missing fixture value') })
	glibc_new := u32(strings.index('GLIBC_2.34') or { panic('missing fixture value') })
	plugin := u32(strings.index('libplugin.so.1') or { panic('missing fixture value') })
	plugin_version := u32(strings.index('PLUGIN_1.0') or { panic('missing fixture value') })
	malloc_name := u32(strings.index('malloc') or { panic('missing fixture value') })
	// Two version-need records. The first contains two auxiliary entries.
	put16(mut bytes, 0x80, 1)
	put16(mut bytes, 0x82, 2)
	put32(mut bytes, 0x84, libc)
	put32(mut bytes, 0x88, 16)
	put32(mut bytes, 0x8c, 48)
	put16(mut bytes, 0x96, 2)
	put32(mut bytes, 0x98, glibc_old)
	put32(mut bytes, 0x9c, 16)
	put16(mut bytes, 0xa6, 0x8003)
	put32(mut bytes, 0xa8, glibc_new)
	put16(mut bytes, 0xb0, 1)
	put16(mut bytes, 0xb2, 1)
	put32(mut bytes, 0xb4, plugin)
	put32(mut bytes, 0xb8, 16)
	put16(mut bytes, 0xc6, 4)
	put32(mut bytes, 0xc8, plugin_version)
	// Null/local and unversioned-global indexes do not identify a library.
	for i, entry in [u16(0), 2, 4, 1, 0x8003] { put16(mut bytes, 0x180 + i * 2, entry) }
	for i in 1 .. 3 {
		put32(mut bytes, 0x200 + i * 24, malloc_name)
		bytes[0x204 + i * 24] = 0x12 // global, function, undefined section
		put64(mut bytes, 0x300 + (i - 1) * 24, u64(0x1380 + (i - 1) * 8))
		put64(mut bytes, 0x308 + (i - 1) * 24, (u64(i) << 32) | 7)
	}
	table := ElfSymbols{ offset: 0x200, count: 5, strings: 0, string_size: u64(strings.len) }
	tags := {
		u64(0x6ffffff0): u64(0x1180)
		u64(0x6ffffffe): u64(0x1080)
		u64(0x6fffffff): u64(2)
	}
	return bytes, table, tags
}

fn test_elf_version_identity_binds_imports_without_changing_names() {
	bytes, table, tags := elf_version_fixture()
	mut img := Image{ data: bytes, mappings: [Mapping{ va: 0x1000, size: 0x400, file_size: 0x400, readable: true }] }
	versions := elf_versions(&img, &tags, table) or { panic(err) }
	libc := versions.of_symbol(&img, 1) or { panic('libc version missing') }
	assert libc.library == 'libc.so.6'
	assert libc.version == 'GLIBC_2.2.5'
	plugin := versions.of_symbol(&img, 2) or { panic('plugin version missing') }
	assert plugin.library == 'libplugin.so.1'
	assert plugin.version == 'PLUGIN_1.0'
	hidden := versions.of_symbol(&img, 4) or { panic('hidden version index missing') }
	assert hidden.library == 'libc.so.6'
	assert hidden.version == 'GLIBC_2.34'
	assert versions.of_symbol(&img, 0) == none
	assert versions.of_symbol(&img, 3) == none
	assert versions.of_symbol(&img, 5) == none
	elf_relocations(mut img, 0x1300, 48, table, &versions) or { panic(err) }
	assert img.imports.len == 2
	assert img.imports[0].name == 'malloc'
	assert img.imports[0].library == 'libc.so.6'
	assert img.imports[1].name == 'malloc'
	assert img.imports[1].library == 'libplugin.so.1'
	assert img.relocations.len == 2
	assert img.relocations[0].kind == 7 && img.relocations[0].slot == 0x1380
	assert img.relocations[0].status == .binding && img.relocations[0].symbol == 'malloc'
	assert img.relocations[1].library == 'libplugin.so.1'
}

fn test_elf_retains_unsupported_relocation_without_creating_a_pointer() {
	mut bytes := []u8{len: 32}
	put64(mut bytes, 0, 0x1018)
	put64(mut bytes, 8, 2)
	put64(mut bytes, 16, u64(i64(-4)))
	mut img := Image{ data: bytes, mappings: [Mapping{ va: 0x1000, size: 32, file_size: 32 }] }
	elf_relocations(mut img, 0x1000, 24, ElfSymbols{}, &ElfVersions{})!
	assert img.imports.len == 0 && img.pointers.len == 0
	assert img.relocations[0] == Relocation{
		slot:   0x1018
		source: .elf_rela
		kind:   2
		width:  4
		addend: i64(-4)
	}
}

fn test_elf_relr_expands_bitmap_into_individual_records() {
	mut bytes := []u8{len: 64}
	put64(mut bytes, 0, 0x1020)
	put64(mut bytes, 8, 5) // First bitmap covers the slot at 0x1030.
	put64(mut bytes, 32, 0x1008)
	put64(mut bytes, 48, 0x1010)
	mut img := Image{ data: bytes, mappings: [Mapping{ va: 0x1000, size: 64, file_size: 64 }] }
	elf_relr(mut img, 0x1000, 16)!
	assert img.relocations.len == 2
	assert img.relocations[0].source == .elf_relr && img.relocations[0].slot == 0x1020
	assert img.relocations[1].source == .elf_relr && img.relocations[1].slot == 0x1030
	assert (img.relocations[1].target or { panic('missing RELR target') }) == u64(0x1010)
}

fn test_malformed_elf_version_requirements_never_supply_identity() {
	for corruption in 0 .. 5 {
		fixture, table, tags := elf_version_fixture()
		mut img := Image{ data: fixture, mappings: [Mapping{ va: 0x1000, size: 0x400, file_size: 0x400, readable: true }] }
		match corruption {
			0 { put32(mut img.data, 0x8c, 0x7000) } // link leaves mapped file
			1 { put32(mut img.data, 0x9c, 0) } // two aux records declared, only one linked
			2 { put16(mut img.data, 0xc6, 2) } // conflicting owner for version index 2
			3 { put32(mut img.data, 0xc8, 0xffffffff) } // name outside dynamic strings
			else { put32(mut img.data, 0x88, 0) } // auxiliary record overlaps header
		}
		if _ := elf_versions(&img, &tags, table) {
			assert false, 'malformed version metadata accepted'
		}
	}
}

fn test_pe_import_and_pdata() {
	mut bytes := pe_fixture()
	// Import directory RVA 0x1050, two descriptors (one terminating).
	put32(mut bytes, 0x110, 0x1050)
	put32(mut bytes, 0x114, 40)
	put32(mut bytes, 0x250, 0x1090)
	put32(mut bytes, 0x25c, 0x10c0)
	put32(mut bytes, 0x260, 0x10a0)
	put64(mut bytes, 0x290, 0x10e0)
	for i, c in 'KERNEL32.dll'.bytes() { bytes[0x2c0 + i] = c }
	for i, c in 'ExitProcess'.bytes() { bytes[0x2e2 + i] = c }
	// Runtime-function directory, with an ordinary version-1 unwind record.
	put32(mut bytes, 0x120, 0x1100)
	put32(mut bytes, 0x124, 12)
	put32(mut bytes, 0x300, 0x1000)
	put32(mut bytes, 0x304, 0x1001)
	put32(mut bytes, 0x308, 0x1120)
	bytes[0x320] = 1
	img := parse(bytes) or { panic(err) }
	assert img.imports.len == 1
	assert img.imports[0].name == 'ExitProcess'
	assert img.imports[0].library == 'KERNEL32.dll'
	assert img.imports[0].slot == 0x1400010a0
	assert img.read_pointer(0x1400010a0) == none
	mut found := false
	for hint in img.functions {
		if hint.source == 'pdata' {
			assert hint.address == img.entry
			assert hint.size == 1
			found = true
		}
	}
	assert found
}

fn test_pe_base_relocation_skips_highadj_companion_word() {
	mut bytes := pe_fixture()
	put32(mut bytes, 0x130, 0x1030) // Base relocation directory.
	put32(mut bytes, 0x134, 16)
	put32(mut bytes, 0x230, 0x1000)
	put32(mut bytes, 0x234, 16)
	put16(mut bytes, 0x238, 0x4080)
	put16(mut bytes, 0x23a, 0xabcd)
	put16(mut bytes, 0x23c, 0xa090)
	put64(mut bytes, 0x290, 0x140001000)
	img := parse(bytes)!
	assert img.pointers == [PointerSlot{ slot: 0x140001090, target: 0x140001000 }]
	assert img.relocations.len == 2
	assert img.relocations[0].kind == 4
	assert (img.relocations[0].addend or { panic('missing HIGHADJ addend') }) == i64(i16(0xabcd))
	assert img.relocations[1].slot == 0x140001090 && img.relocations[1].status == .resolved
	assert (img.relocations[1].target or { panic('missing DIR64 target') }) == u64(0x140001000)
}

fn test_eh_frame_signed_pcrel_range() {
	mut data := []u8{len: 40}
	put32(mut data, 0, 16)
	data[8] = 1
	data[9] = `z`
	data[10] = `R`
	data[12] = 1
	data[13] = 0x78
	data[14] = 16
	data[15] = 1
	data[16] = 0x1b
	put32(mut data, 20, 16)
	put32(mut data, 24, 24)
	put32(mut data, 28, u32(i32(-0x101c)))
	put32(mut data, 32, 16)
	mut img := Image{
		data:     data
		mappings: [
			Mapping{ va: 0x1000, size: 16, executable: true },
			Mapping{ va: 0x2000, size: 40, file_size: 40, readable: true },
		]
	}
	load_eh_frame(mut img, 0x2000, 40) or { panic(err) }
	assert img.functions.len == 1
	assert img.functions[0].address == 0x1000
	assert img.functions[0].size == 16
	assert img.functions[0].source == 'eh_frame'
}

fn test_chained_pointer_encodings() {
	base := u64(0x100000000)
	plain := decode_chain(u64(0x4010) | (u64(0xab) << 36) | (u64(5) << 51), 6, base)
	assert !plain.bind
	assert plain.target == (base + 0x4010) | (u64(0xab) << 56)
	assert plain.next == 5
	bound := decode_chain((u64(1) << 62) | 0x1234 | (u64(0x7ffff) << 32) | (u64(4) << 51), 1, base)
	assert bound.bind
	assert bound.ordinal == 0x1234
	assert bound.addend == -1
	assert bound.next == 4
	auth := decode_chain((u64(1) << 63) | 0x8010 | (u64(0xbeef) << 32) | (u64(1) << 51), 9, base)
	assert !auth.bind
	assert auth.target == base + 0x8010
	assert auth.next == 1
}

fn test_dyld_bind_and_rebase_opcodes() {
	mut data := []u8{len: 128}
	put64(mut data, 64, 0x100001234)
	// Rebase: pointer, segment 0 + 64, do one, done.
	ops := [u8(0x11), 0x20, 64, 0x51, 0]
	for i, byte in ops { data[i] = byte }
	// Bind: ordinal 1, symbol "puts", pointer, segment 0 + 72, bind, done.
	bind := [u8(0x11), 0x40, `p`, `u`, `t`, `s`, 0, 0x51, 0x70, 72, 0x90, 0]
	for i, byte in bind { data[16 + i] = byte }
	mut img := Image{
		data:       data
		image_base: 0x100000000
		libraries:  ['libSystem.B.dylib']
		mappings:   [Mapping{ va: 0x100000000, size: 128, file_size: 128, readable: true }]
	}
	segments := [Mapping{ va: 0x100000000, size: 128 }]
	macho_rebases(mut img, &segments, MachBlob{ size: 5 }) or { panic(err) }
	macho_binds(mut img, &segments, MachBlob{ offset: 16, size: 12 }, false) or { panic(err) }
	assert img.pointers.len == 1
	assert img.pointers[0].slot == 0x100000040
	assert img.pointers[0].target == 0x100001234
	assert img.imports.len == 1
	assert img.imports[0].slot == 0x100000048
	assert img.imports[0].name == 'puts'
	assert img.imports[0].library == 'libSystem.B.dylib'
	assert img.relocations.len == 2
	assert img.relocations[0].source == .macho_rebase
	assert (img.relocations[0].target or { panic('missing rebase target') }) == u64(0x100001234)
	assert img.relocations[1].source == .macho_bind && img.relocations[1].status == .binding
	assert img.relocations[1].symbol == 'puts' && img.relocations[1].library == 'libSystem.B.dylib'
}
