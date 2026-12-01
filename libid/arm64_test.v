// vtest vflags: -ownership
module libid

import discover
import image

fn arm_signature_fixture(base u64, data_delta u64, offset u32, access string) (image.Image, discover.Program) {
	pages := data_delta >> 12
	adrp := u32(0x90000008) | u32(pages & 3) << 29 | u32(pages >> 2) << 5
	partner := match access {
		'add' { u32(0x91000100) | offset << 10 }
		'ldr' { u32(0xf9400100) | (offset >> 3) << 10 }
		else { u32(0xf9000100) | (offset >> 3) << 10 }
	}
	mut bytes := []u8{len: 0x300}
	for index, word in [adrp, partner, u32(0xd65f03c0)] {
		for part in 0 .. 4 { bytes[index * 4 + part] = u8(word >> (8 * part)) }
	}
	// Unrelated page strings must not become data context for a completed address.
	for index, byte in 'page at ${base:x}\x00'.bytes() { bytes[0x100 + index] = byte }
	for index, byte in 'same reference\x00'.bytes() { bytes[0x100 + int(offset) + index] = byte }
	img := image.Image{
		arch:     .aarch64
		data:     bytes
		mappings: [
			image.Mapping{ va: base, size: 12, file_size: 12, readable: true, executable: true },
			image.Mapping{ va: base + data_delta, size: 0x200, file_size: 0x200, file_offset: 0x100, readable: true },
		]
	}
	program := discover.Program{ functions: [discover.Function{ address: base, blocks: [discover.Block{ address: base, end_address: base + 12 }] }] }
	return img, program
}

fn test_arm64_signatures_normalize_completed_address_relocations() {
	for access in ['add', 'ldr', 'str'] {
		first, p1 := arm_signature_fixture(0x1000, 0x1000, 0x80, access.clone())
		second, p2 := arm_signature_fixture(0x9000, 0x7000, 0xc0, access.clone())
		empty := []u32{}
		s1 := compute(&first, &p1, &empty)
		s2 := compute(&second, &p2, &empty)
		assert s1.sigs == s2.sigs, access
		assert s1.sigs[0].refs == 1
		assert s1.sigs[0].masked == 6
	}
}

fn arm_branch_signature(word u32) Signature {
	bytes := [u8(word), u8(word >> 8), u8(word >> 16), u8(word >> 24)]
	img := image.Image{ arch: .aarch64, data: bytes, mappings: [image.Mapping{ va: 0x1000, size: 4, file_size: 4, readable: true, executable: true }] }
	program := discover.Program{ functions: [discover.Function{ address: 0x1000, blocks: [discover.Block{ address: 0x1000, end_address: 0x1004 }] }] }
	empty := []u32{}
	return compute(&img, &program, &empty).sigs[0]
}

fn test_arm64_branch_masks_preserve_condition_and_tested_bit() {
	assert arm_branch_signature(0x94000020) == arm_branch_signature(0x94000040)
	assert arm_branch_signature(0x54000400) == arm_branch_signature(0x54000800)
	assert arm_branch_signature(0x54000400).code != arm_branch_signature(0x54000401).code
	assert arm_branch_signature(0xb4000400) == arm_branch_signature(0xb4000800)
	assert arm_branch_signature(0xb4000400).code != arm_branch_signature(0xb5000400).code
	assert arm_branch_signature(0x36000400) == arm_branch_signature(0x36000800)
	assert arm_branch_signature(0x36000400).code != arm_branch_signature(0x36080400).code
}

fn arm_family_file(family string, code u64) SigFile {
	return SigFile{ meta: Meta{ family: family }, names: ['name'], libraries: ['library'], entries: [Entry{ code: code, len: 64 }] }
}

fn test_signature_merges_reject_mixed_architectures_without_mutation() {
	for family in ['gnu', 'msvc'] {
		first := arm_family_file(family.clone(), 1)
		second := arm_family_file(family + '-arm64', 2)
		mut builder := Builder{}
		builder.add_file(&first) or { panic(err) }
		if _ := builder.add_file(&second) {
			assert false, 'mixed signature families accepted'
		} else {
			assert err.msg().contains('separate file')
			assert err.msg().contains(family + '-arm64')
		}
		assert builder.meta.family == family && builder.entries.len == 1
		compatible := arm_family_file(family, 3)
		builder.add_file(&compatible) or { panic(err) }
		assert builder.entries.len == 2
	}
	unknown := arm_family_file('', 1)
	known := arm_family_file('gnu-arm64', 2)
	mut builder := Builder{}
	builder.add_file(&unknown) or { panic(err) }
	if _ := builder.add_file(&known) {
		assert false, 'unclassified entries acquired an architecture during merge'
	}
}

fn test_arm64_toolsets_select_only_their_architecture_family() {
	metas := [Meta{ family: 'gnu' }, Meta{ family: 'gnu-arm64' }, Meta{ family: 'msvc' },
		Meta{ family: 'msvc-arm64' }]
	for index, meta in metas {
		selection := select_metadata(&metas, &Toolset{ family: meta.family })
		assert selection.files.len == 1 && selection.files[0].file == index
	}
	truncated_pe := image.Image{ arch: .aarch64, format: .pe }
	assert identify_toolset(&truncated_pe).family == 'gnu-arm64'
}
