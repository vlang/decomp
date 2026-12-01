// SPDX-License-Identifier: MIT
module pipeline

import image

fn global_symbol_fixture(address u64, name string, size u64) image.Symbol {
	return image.Symbol{ address: address, name: name, size: size, kind: .object }
}

fn global_transfer_fixture(symbols []image.Symbol) Session {
	return Session{
		img: image.Image{
			symbols:  symbols
			mappings: [image.Mapping{ va: 0x2000, size: 0x100, readable: true, writable: true }]
			imports:  [image.Import{ slot: 0x2080, name: 'imported' }]
		}
	}
}

fn test_transfer_globals_uses_reciprocal_symbol_identity() {
	before := global_transfer_fixture([
		global_symbol_fixture(0x2000, 'same', 8),
		global_symbol_fixture(0x2000, 'same', 0),
		global_symbol_fixture(0x2008, 'first_alias', 8),
		global_symbol_fixture(0x2008, 'second_alias', 8),
		global_symbol_fixture(0x2010, 'merged_first', 8),
		global_symbol_fixture(0x2018, 'merged_second', 8),
		global_symbol_fixture(0x2020, 'duplicated', 8),
		global_symbol_fixture(0x2028, 'duplicated', 8),
		global_symbol_fixture(0x2080, 'imported', 8),
	])
	after := global_transfer_fixture([
		global_symbol_fixture(0x2040, 'same', 8),
		global_symbol_fixture(0x2048, 'first_alias', 8),
		global_symbol_fixture(0x2050, 'second_alias', 8),
		global_symbol_fixture(0x2058, 'merged_first', 8),
		global_symbol_fixture(0x2058, 'merged_second', 8),
		global_symbol_fixture(0x2060, 'duplicated', 8),
		global_symbol_fixture(0x2068, 'imported', 8),
	])
	mut targets := map[u64]TransferTarget{}
	transfer_global_targets(&before, &after, mut targets)
	assert targets[0x2000].subject.address == 0x2040
	assert targets[0x2000].source_size == 8 && targets[0x2000].target_size == 8
	for address in [u64(0x2008), 0x2010, 0x2018, 0x2020, 0x2028] {
		assert targets[address].reason == 'global symbol match is ambiguous'
	}
	assert u64(0x2080) !in targets
}

fn test_transfer_globals_with_conflicting_or_truncated_extents_have_unknown_sizes() {
	before := global_transfer_fixture([
		global_symbol_fixture(0x2000, 'conflicting', 8),
		global_symbol_fixture(0x2000, 'conflicting_alias', 4),
		global_symbol_fixture(0x2008, 'unsized', 0),
		global_symbol_fixture(0x2010, 'bounded', 8),
	])
	after := global_transfer_fixture([
		global_symbol_fixture(0x2040, 'conflicting', 8),
		global_symbol_fixture(0x2048, 'unsized', 0),
		global_symbol_fixture(0x20fc, 'bounded', 8),
	])
	mut targets := map[u64]TransferTarget{}
	transfer_global_targets(&before, &after, mut targets)
	assert targets[0x2000].subject.address == 0x2040 && targets[0x2000].source_size == 0
	assert targets[0x2008].subject.address == 0x2048 && targets[0x2008].target_size == 0
	assert targets[0x2010].subject.address == 0x20fc && targets[0x2010].target_size == 0
}
