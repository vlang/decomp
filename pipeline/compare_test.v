// SPDX-License-Identifier: MIT
module pipeline

import discover
import image
import x86

fn comparison_fixture_function(address u64, size u64, name string, source string) discover.Function {
	return discover.Function{
		address:      address
		name:         name
		source:       source
		instructions: [x86.Instruction{ address: address }]
		blocks:       [discover.Block{ address: address, end_address: address + size, instructions: [0] }]
	}
}

fn test_comparison_reports_name_matches_moved_code_and_unpaired_duplicates() {
	before := Session{
		img:     image.Image{
			data:     [u8(0x31), 0xc0, 0xc3, 0x6a, 7, 0x58, 0xc3, 0xc3, 0xc3, 0x90, 0xc3]
			mappings: [image.Mapping{ va: 0x1000, size: 11, file_size: 11, executable: true }]
		}
		program: discover.Program{
			functions: [
				comparison_fixture_function(0x1000, 3, 'counter', 'symbol'),
				comparison_fixture_function(0x1003, 4, 'sub_1003', 'gap'),
				comparison_fixture_function(0x1007, 1, 'sub_1007', 'gap'),
				comparison_fixture_function(0x1008, 1, 'sub_1008', 'gap'),
				comparison_fixture_function(0x1009, 2, 'removed', 'symbol'),
			]
		}
	}
	after := Session{
		img:     image.Image{
			data:     [u8(0x31), 0xd2, 0xc3, 0x6a, 7, 0x58, 0xc3, 0xc3, 0x31, 0xc9, 0xc3]
			mappings: [image.Mapping{ va: 0x2000, size: 11, file_size: 11, executable: true }]
		}
		program: discover.Program{
			functions: [
				comparison_fixture_function(0x2000, 3, 'counter', 'symbol'),
				comparison_fixture_function(0x2003, 4, 'sub_2003', 'gap'),
				comparison_fixture_function(0x2007, 1, 'sub_2007', 'gap'),
				comparison_fixture_function(0x2008, 3, 'added', 'symbol'),
			]
		}
	}
	result := compare(&before, &after) or { panic(err) }
	rows := result.functions
	assert rows.map(it.status) == ['matched', 'matched', 'ambiguous', 'ambiguous', 'removed',
		'ambiguous', 'added']
	assert rows[0].evidence == 'symbol' && rows[0].code == 'different' && rows[0].moved
	assert rows[1].evidence == 'exact_bytes' && rows[1].code == 'identical_bytes' && rows[1].moved
	assert rows[1].after?.address == '0x2003'
	assert rows[2].after == none && rows[2].candidates == 1
	assert rows[5].before == none && rows[5].candidates == 2
}

fn test_comparison_reports_masked_displacements_as_separate_evidence() {
	before := Session{
		img:     image.Image{
			data:     [u8(0xe8), 1, 0, 0, 0, 0xc3, 0xc3]
			mappings: [image.Mapping{ va: 0x1000, size: 7, file_size: 7, executable: true }]
		}
		program: discover.Program{
			functions: [
				comparison_fixture_function(0x1000, 6, 'sub_1000', 'gap'),
				comparison_fixture_function(0x1006, 1, 'callee', 'symbol'),
			]
		}
	}
	after := Session{
		img:     image.Image{
			data:     [u8(0xe8), 2, 0, 0, 0, 0xc3, 0x90, 0xc3]
			mappings: [image.Mapping{ va: 0x2000, size: 8, file_size: 8, executable: true }]
		}
		program: discover.Program{
			functions: [
				comparison_fixture_function(0x2000, 6, 'sub_2000', 'gap'),
				comparison_fixture_function(0x2007, 1, 'callee', 'symbol'),
			]
		}
	}
	result := compare(&before, &after) or { panic(err) }
	assert result.functions[0].evidence == 'masked_signature'
	assert result.functions[0].code == 'same_masked_signature'
	assert result.functions[0].after?.address == '0x2000'
	assert result.functions[1].evidence == 'symbol'
}

fn test_comparison_rejects_different_architectures() {
	before := Session{ img: image.Image{ arch: .x86_64 } }
	after := Session{ img: image.Image{ arch: .aarch64, abi: .aapcs64 } }
	if _ := compare(&before, &after) {
		assert false
	}
}
