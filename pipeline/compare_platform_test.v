// SPDX-License-Identifier: MIT
module pipeline

import crypto.sha256
import discover
import image
import project
import x86

fn platform_compare_session(address u64, bytes []u8) Session {
	return Session{
		img:     image.Image{ data: bytes.clone(), mappings: [image.Mapping{ va: address, size: u64(bytes.len), file_size: u64(bytes.len), executable: true }] }
		program: discover.Program{
			functions: [discover.Function{
				address:      address
				name:         'entry'
				source:       'symbol'
				instructions: [x86.Instruction{ address: address }]
				blocks:       [discover.Block{ address: address, end_address: address + u64(bytes.len), instructions: [0] }]
			}]
		}
	}
}

fn test_reviewed_comparison_honors_rejection_and_exact_binary_identity() {
	before := platform_compare_session(0x1000, [u8(0x90), 0xc3])
	after := platform_compare_session(0x2000, [u8(0x91), 0xc3])
	decisions := [project.MatchDecision{
		before_sha256: sha256.sum(before.img.source_bytes()).hex()
		after_sha256:  sha256.sum(after.img.source_bytes()).hex()
		before:        '0x1000'
		after:         '0x2000'
		action:        'reject'
	}]
	result := compare_reviewed(&before, &after, &decisions) or { panic(err) }
	assert result.functions.len == 2
	assert result.functions[0].status == 'removed'
	assert result.functions[1].status == 'added'
	accepted_base := decisions[0].clone()
	accepted := [project.MatchDecision{ ...accepted_base, action: 'accept' }]
	reviewed := compare_reviewed(&before, &after, &accepted) or { panic(err) }
	assert reviewed.functions.len == 1
	assert reviewed.functions[0].evidence == 'user_accepted'
	assert reviewed.functions[0].code == 'different'
	foreign_base := decisions[0].clone()
	foreign := [project.MatchDecision{ ...foreign_base, after_sha256: 'f'.repeat(64) }]
	ignored := compare_reviewed(&before, &after, &foreign) or { panic(err) }
	assert ignored.functions[0].evidence == 'symbol'
}

fn test_reviewed_comparison_rejects_stale_function_entries() {
	before := platform_compare_session(0x1000, [u8(0xc3)])
	after := platform_compare_session(0x2000, [u8(0x90), 0xc3])
	decisions := [project.MatchDecision{
		before_sha256: sha256.sum(before.img.source_bytes()).hex()
		after_sha256:  sha256.sum(after.img.source_bytes()).hex()
		before:        '0x1001'
		after:         '0x2000'
		action:        'accept'
	}]
	if _ := compare_reviewed(&before, &after, &decisions) {
		assert false
	}
}

fn platform_feature_function(address u64, mnemonic string, immediate u64) discover.Function {
	mut instructions := []x86.Instruction{}
	for i in 0 .. 12 {
		instructions << x86.Instruction{
			address:  address + u64(i)
			mnemonic: mnemonic.clone()
			operands: [x86.Operand{ kind: .imm, width: 32, immediate: immediate, visible: true }]
		}
	}
	return discover.Function{
		address:      address
		instructions: instructions
		blocks:       [discover.Block{ address: address, end_address: address + 12, end: .ret }]
	}
}

fn test_similarity_survives_constants_and_relocation_but_stays_a_review_candidate() {
	left := platform_feature_function(0x1000, 'add', 42)
	right := platform_feature_function(0x2000, 'add', 99)
	unrelated := platform_feature_function(0x3000, 'xor', 99)
	generated := similarity_index(&Session{
		img:     image.Image{ data: [u8(0xc3)], arch: .x86_64 }
		program: discover.Program{ functions: [left.clone()] }
	})
	generated.validate() or { panic(err) }
	assert generated.functions.len == 1
	assert generated.functions[0].abi == 'sysv_amd64'
	hash_a := 'a'.repeat(64)
	hash_b := 'b'.repeat(64)
	path := 'binary'
	arch := 'x86_64'
	abi := 'sysv_amd64'
	a := comparison_features(&left, &hash_a, &hash_a, &path, &arch, &abi) or { panic('no features') }
	b := comparison_features(&right, &hash_b, &hash_b, &path, &arch, &abi) or { panic('no features') }
	c := comparison_features(&unrelated, &hash_b, &hash_b, &path, &arch, &abi) or { panic('no features') }
	index := SimilarityIndex{ functions: [b, c] }
	results := search_similarity(&index, &a, 0.75, 10) or { panic(err) }
	assert results.len == 1
	assert results[0].after.address == '0x2000'
	assert results[0].score == 1.0
	assert results[0].status == 'candidate_requires_review'
	other_arch := FunctionFeatures{ binary_sha256: a.binary_sha256.clone(), input_identity: a.input_identity.clone(), architecture: 'aarch64', abi: a.abi.clone(), address: a.address.clone(), instructions: a.instructions, blocks: a.blocks, operations: a.operations.clone(), graph: a.graph.clone() }
	assert search_similarity(&index, &other_arch, 0.5, 10)!.len == 0
}

fn test_similarity_index_update_replaces_one_binary_and_retains_other_binaries() {
	base := FunctionFeatures{
		binary_sha256: 'a'.repeat(64)
		address:       '0x10'
		architecture:  'x86_64'
		abi:           'sysv_amd64'
		instructions:  8
		operations:    {
			'op:add': 8
		}
	}
	other := FunctionFeatures{
		binary_sha256: 'b'.repeat(64)
		address:       '0x10'
		architecture:  'x86_64'
		abi:           'sysv_amd64'
		instructions:  8
		operations:    {
			'op:add': 8
		}
	}
	prior := SimilarityIndex{ functions: [base.clone(), other] }
	new := SimilarityIndex{
		functions: [FunctionFeatures{
			binary_sha256: 'a'.repeat(64)
			address:       '0x20'
			architecture:  'x86_64'
			abi:           'sysv_amd64'
			instructions:  8
			operations:    {
				'op:add': 8
			}
		}]
	}
	merged := merge_similarity_indexes(&prior, &new) or { panic(err) }
	assert merged.functions.len == 2
	assert merged.functions[0].binary_sha256 == 'b'.repeat(64)
	assert merged.functions[1].address == '0x20'
	duplicate := SimilarityIndex{ functions: [merged.functions[0].clone(), merged.functions[0].clone()] }
	if _ := duplicate.validate() {
		assert false
	}
}
