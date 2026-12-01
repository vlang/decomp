// vtest vflags: -ownership
module pipeline

import arm64
import discover
import x86

fn arm_annotation_function(words []u32, address u64) discover.Function {
	mut instructions := []x86.Instruction{}
	for index, word in words {
		instructions << arm64.decode_word(word, address + u64(index * 4)) or { panic(err) }
	}
	return discover.Function{ address: address, instructions: instructions, blocks: [discover.Block{ address: address, end_address: address + u64(words.len * 4) }] }
}

fn arm_annotation_hash(words []u32) string {
	function := arm_annotation_function(words, 0x1000)
	hash, _ := function_fingerprint(&function)
	return hash
}

fn test_arm64_fingerprints_normalize_only_proven_low12_partners() {
	for opcode in [u32(0x91000100), 0xf9400100, 0xf9000100] {
		a := arm_annotation_hash([u32(0xb0000008), opcode | (0x10 << 10), u32(0xd65f03c0)])
		b := arm_annotation_hash([u32(0xf0000008), opcode | (0x20 << 10), u32(0xd65f03c0)])
		assert a == b
	}
	// Copying an ADRP page register retains evidence for the following ADD.
	a := arm_annotation_hash([u32(0xb0000008), 0xaa0803e9, 0x91020120, 0xd65f03c0])
	b := arm_annotation_hash([u32(0xf0000008), 0xaa0803e9, 0x91030120, 0xd65f03c0])
	assert a == b
	// Ordinary immediate arithmetic and field offsets remain part of the hash.
	assert arm_annotation_hash([u32(0x91000400), 0xd65f03c0]) != arm_annotation_hash([
		u32(0x91000800),
		0xd65f03c0,
	])
	assert arm_annotation_hash([u32(0xb0000008), 0x91020108, 0xf9400500, 0xd65f03c0]) != arm_annotation_hash([
		u32(0xb0000008),
		0x91020108,
		0xf9400900,
		0xd65f03c0,
	])
	// ADR targets are PC-relative even in images whose addresses are below 64 KiB.
	first := arm_annotation_function([u32(0x10000080), 0xd65f03c0], 0x1000)
	second := arm_annotation_function([u32(0x10000100), 0xd65f03c0], 0x2000)
	first_hash, _ := function_fingerprint(&first)
	second_hash, _ := function_fingerprint(&second)
	assert first_hash == second_hash
}

fn test_arm64_fingerprints_drop_page_facts_on_clobbers_and_block_entries() {
	for clobber in [u32(0xd2800008), 0x2a0803e8, 0xf8008500, 0xffffffff, 0x94000020] {
		a := arm_annotation_hash([u32(0xb0000008), clobber, 0x91020100, 0xd65f03c0])
		b := arm_annotation_hash([u32(0xb0000008), clobber, 0x91030100, 0xd65f03c0])
		assert a != b
	}
	mut a := arm_annotation_function([u32(0xb0000008), 0x91020100, 0xd65f03c0], 0x1000)
	mut b := arm_annotation_function([u32(0xb0000008), 0x91030100, 0xd65f03c0], 0x1000)
	a.blocks << discover.Block{ address: 0x1004, end_address: 0x100c }
	b.blocks << discover.Block{ address: 0x1004, end_address: 0x100c }
	af, _ := function_fingerprint(&a)
	bf, _ := function_fingerprint(&b)
	assert af != bf
}
