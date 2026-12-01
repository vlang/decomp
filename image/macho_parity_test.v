// vtest vflags: -ownership
// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module image

import os

fn test_upstream_macho_import_slots_and_stubs() {
	img := open(os.join_path(@VMODROOT, 'image', 'testdata', 'macho-arm64')) or { panic(err) }
	assert img.warnings.len == 0
	assert img.imports.len == 8, 'dyld bindings and indirect symbols describe the same eight slots'
	mut entropy := 0
	mut entropy_stubs := 0
	mut strlen := 0
	for imported in img.imports {
		assert imported.slot != 0, 'callable stubs must remain attached to their actual pointer slots'
		assert img.read_pointer(imported.slot) == none
		if imported.name == '_getentropy' {
			entropy++
			assert imported.weak
			if imported.stub != 0 { entropy_stubs++ }
		}
		if imported.name == '_strlen' {
			strlen++
			assert imported.slot == 0x100008018
			assert imported.stub == 0x100001828
			assert img.import_index(imported.stub, 0)? == img.import_index(0, imported.slot)?
			assert img.import_index(imported.stub + 4, 0) == none
		}
	}
	assert entropy == 2
	assert entropy_stubs == 1
	assert strlen == 1
	assert img.import_stubs.len == 5
}

fn test_upstream_macho_header_symbol_is_data() {
	img := open(os.join_path(@VMODROOT, 'image', 'testdata', 'macho-arm64')) or { panic(err) }
	mut found := false
	for symbol in img.symbols {
		if symbol.name == '__mh_execute_header' {
			found = true
			assert symbol.address == img.image_base
			assert symbol.kind == .object
		}
	}
	assert found
}

fn macho_parity_stub_slot(words []u32, address u64) ?u64 {
	mut bytes := []u8{len: words.len * 4}
	for i, word in words {
		for j in 0 .. 4 { bytes[i * 4 + j] = u8(word >> (j * 8)) }
	}
	size := u64(bytes.len)
	img := Image{
		data:     bytes
		arch:     .aarch64
		mappings: [Mapping{ va: address, size: size, file_size: size }]
	}
	return macho_stub_slot(&img, address, size)
}

fn test_upstream_macho_stub_slot_decoding() {
	// fd-image/src/macho.rs::stub_slots_are_decoded_from_the_stub_code.
	assert macho_parity_stub_slot([u32(0x90000010) | (3 << 29), 0xf9400210 | (3 << 10), 0xd61f0200],
		0x100001ff4)? == 0x100004018
	assert macho_parity_stub_slot([u32(0x90000010) | (3 << 29) | (0x7ffff << 5), 0xf9400210,
		0xd61f0200],
		0x100008008)? == 0x100007000
	assert macho_parity_stub_slot([u32(0x90000011) | (1 << 29), 0x91000231 | (0x28 << 10), 0xf9400230,
		0xd71f0a11],
		0x100002000)? == 0x100003028
	assert macho_parity_stub_slot([u32(0x90000010), 0xf9400230, 0xd61f0200], 0x1000) == none
	assert macho_parity_stub_slot([u32(0x14000010), 0xf9400210, 0xd61f0200], 0x1000) == none
	assert macho_parity_stub_slot([u32(0x90000010)], 0x1000) == none
}

fn test_macho_undecodable_stub_does_not_match_slot_zero() {
	// No ADRP, and an indirect-symbol LOCAL marker: neither route identifies
	// this stub. A separate binding at address zero must not stand in for None.
	mut img := Image{
		data:     [u8(0), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]
		arch:     .aarch64
		mappings: [Mapping{ va: 0x1000, size: 8, file_size: 8, executable: true }]
		imports:  [Import{ name: 'binding_at_zero', slot: 0 }]
	}
	sections := [MachIndirect{ address: 0x1000, size: 8, kind: 8, stride: 8 }]
	macho_imports(mut img, 0, 0, 0, 0, 8, 1, &sections)!
	assert img.import_stubs.len == 0, 'an undecodable stub must not become a slot-zero import'
	assert img.imports[0].stub == 0
	assert img.warnings.len == 1
}
