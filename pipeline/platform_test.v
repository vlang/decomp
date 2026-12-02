// SPDX-License-Identifier: MIT
// vtest vflags: -ownership
module pipeline

import discover
import image
import project
import x86

fn platform_test_function(address u64, body &[]u8, name string) discover.Function {
	mut instructions := []x86.Instruction{}
	mut offset := 0
	for offset < body.len {
		bytes := (*body)[offset..].clone()
		ins := x86.decode(&bytes, address + u64(offset)) or { panic(err) }
		offset += int(ins.length)
		instructions << ins
	}
	count := instructions.len
	return discover.Function{
		address:      address
		name:         name
		source:       'symbol'
		instructions: instructions
		blocks:       [discover.Block{ address: address, end_address: address + u64(body.len), instructions: []int{len: count, init: index}, end: .ret }]
	}
}

fn platform_test_session(address u64, first []u8, second []u8) Session {
	mut bytes := first.clone()
	bytes << second
	return Session{
		img:     image.Image{ data: bytes, mappings: [image.Mapping{ va: address, size: u64(first.len + second.len), file_size: u64(first.len + second.len), executable: true }] }
		program: discover.Program{
			functions: [
				platform_test_function(address, &first, 'first'),
				platform_test_function(address + u64(first.len), &second, 'second'),
			]
		}
	}
}

fn test_explicit_match_decisions_override_symbols_without_claiming_code_identity() {
	before := platform_test_session(0x1000, [u8(0x31), 0xc0, 0xc3], [u8(0x90), 0xc3])
	after := platform_test_session(0x2000, [u8(0x31), 0xd2, 0xc3], [u8(0x90), 0xc3])
	mut decisions := comparison_identity(&before, &after)
	decisions.decide(&project.MatchDecision{ before: '0x1000', after: '0x2003', decision: 'accept' })!
	report := compare_decisions(&before, &after, &decisions)!
	assert report.functions[0].evidence == 'analyst'
	assert report.functions[0].after?.address == '0x2003'
	assert report.functions[0].code == 'different'
	assert report.functions.filter(it.status == 'matched').len == 1
	wrong := platform_test_session(0x2000, [u8(0x31), 0xc0, 0xc3], [u8(0x90), 0xc3])
	if _ := compare_decisions(&before, &wrong, &decisions) {
		assert false
	}
	wrong_loader := project.MatchDecisions{ before_sha256: decisions.before_sha256.clone(), after_sha256: decisions.after_sha256.clone(), before_loader: 'different mapping', architecture: decisions.architecture.clone(), abi: decisions.abi.clone(), entries: decisions.entries.clone() }
	if _ := compare_decisions(&before, &after, &wrong_loader) {
		assert false
	}
}

fn test_rejected_pair_cannot_reappear_in_automatic_comparison_passes() {
	before := platform_test_session(0x1000, [u8(0x31), 0xc0, 0xc3], [u8(0x90), 0xc3])
	after := platform_test_session(0x2000, [u8(0x31), 0xc0, 0xc3], [u8(0x90), 0xc3])
	mut decisions := comparison_identity(&before, &after)
	decisions.decide(&project.MatchDecision{ before: '0x1000', after: '0x2000', decision: 'reject' })!
	report := compare_decisions(&before, &after, &decisions)!
	assert report.functions[0].status != 'matched'
	assert report.functions[1].status == 'matched'
}

fn test_similarity_ignores_register_allocation_and_constants_but_is_only_advisory() {
	before := platform_test_session(0x1000, [u8(0x83), 0xc0, 1, 0xc3], [u8(0x90), 0xc3])
	after := platform_test_session(0x2000, [u8(0x83), 0xc2, 7, 0xc3], [u8(0x90), 0xc3])
	index := after.similarity_index()
	hits := before.similarity_search(0x1000, &index, 1)!
	assert hits.len == 1 && hits[0].address == '0x2000'
	assert hits[0].score == 1.0
	assert hits[0].evidence == 'structural_similarity_candidate'
	if _ := before.similarity_search(0x1001, &index, 10) {
		assert false
	}
	if _ := before.similarity_search(0x1000, &index, 0) {
		assert false
	}
	other := Session{ img: image.Image{ arch: .aarch64, abi: .aapcs64 } }
	if _ := other.similarity_search(0x1000, &index, 10) {
		assert false
	}
}
