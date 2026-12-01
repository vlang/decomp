// SPDX-License-Identifier: MIT
module pipeline

import image

fn test_program_diff_groups_changes_and_skips_sparse_zero_fill() {
	large := u64(1) << 45
	old := image.Image{
		data:     [u8(1), 2, 3, 4, 0]
		mappings: [
			image.Mapping{ va: 0x1000, size: 3, file_size: 3, readable: true, executable: true },
			image.Mapping{ va: 0x1003, size: 5, file_offset: 3, file_size: 2, readable: true, writable: true, relro: true },
			image.Mapping{ va: 0x1100, size: 7, readable: true },
			image.Mapping{ va: 0x8000, size: large, readable: true },
		]
	}
	new := image.Image{
		data:     [u8(1), 9, 9, 9, 0, 0, 5]
		mappings: [
			image.Mapping{ va: 0x2000, size: 4, file_size: 4, readable: true, executable: true },
			image.Mapping{ va: 0x2004, size: 4, file_offset: 4, file_size: 3, readable: true, writable: true },
			image.Mapping{ va: 0x2200, size: 11, readable: true },
			image.Mapping{ va: 0x9000, size: large, readable: true },
		]
	}
	result := diff_programs(&old, &new, DiffOptions{ relative: true, max_ranges: 1 }) or { panic(err) }
	assert result.compared_bytes == large + 8
	assert result.changed_bytes == 4
	assert result.added_bytes == 11 && result.removed_bytes == 7
	assert result.omitted_byte_ranges == 1 && result.byte_ranges.len == 1
	row := &result.byte_ranges[0]
	assert row.start == '0x1' && row.length == 3
	assert row.before_address == '0x1001' && row.after_address == '0x2001'
	assert row.before_hex == '020304' && row.after_hex == '090909'
	removed := result.mappings.filter(it.status == 'removed')
	assert removed.len == 1 && removed[0].after == none
	assert removed[0].before?.backing == 'zero_fill'
	added := result.mappings.filter(it.status == 'added')
	assert added.len == 1 && added[0].before == none
	assert added[0].after?.backing == 'zero_fill'
	backing := result.mappings.filter(it.start == '0x5')
	assert backing.len == 1 && backing[0].before?.backing == 'zero_fill'
	assert backing[0].after?.file_offset? == '0x5'
	window := diff_programs(&old, &new, DiffOptions{ relative: true, window: true, address: 5, length: 2, max_ranges: 0 }) or { panic(err) }
	assert window.start == '0x5' && window.end == '0x7'
	assert window.compared_bytes == 2 && window.changed_bytes == 1
	assert window.byte_ranges.len == 0 && window.omitted_byte_ranges == 1
}

fn test_program_diff_keeps_duplicate_metadata_counts() {
	old := image.Image{
		mappings: [image.Mapping{ va: 0x1000, size: 64 }]
		sections: [image.Section{ name: '.data', address: 0x1010, size: 4 }]
		imports:  [image.Import{ name: 'call', library: 'demo', slot: 0x1020, version: '1' }]
		exports:  [image.Export{ name: 'table', ordinal: 1, address: 0x1010 }]
		symbols:  [image.Symbol{ name: 'alias', address: 0x1010 },
			image.Symbol{ name: 'alias', address: 0x1010 }]
	}
	new := image.Image{
		mappings: [image.Mapping{ va: 0x2000, size: 64 }]
		sections: [image.Section{ name: '.data', address: 0x2010, size: 4 }]
		imports:  [image.Import{ name: 'call', library: 'demo', slot: 0x2020, version: '2' }]
		exports:  [image.Export{ name: 'table', ordinal: 1, address: 0x2010 }]
		symbols:  [image.Symbol{ name: 'alias', address: 0x2010 }]
	}
	result := diff_programs(&old, &new, DiffOptions{ relative: true }) or { panic(err) }
	assert result.metadata.len == 3
	assert result.metadata.any(it.status == 'removed' && it.item.category == 'symbol' && it.item.address == '0x10')
	assert result.metadata.any(it.status == 'added' && it.item.category == 'import' && it.item.details.ends_with('version=2'))
	assert result.metadata.any(it.status == 'removed' && it.item.category == 'import' && it.item.details.ends_with('version=1'))
	assert result.mappings.len == 0 && result.changed_bytes == 0
}

fn test_program_diff_diagnoses_unavailable_backing_in_the_selected_range() {
	img := image.Image{ data: [u8(0), 1], mappings: [image.Mapping{ va: 0x1000, size: 5, file_size: 5 }] }
	if _ := diff_programs(&img, &img, DiffOptions{}) {
		assert false
	}
	if _ := diff_programs(&img, &img, DiffOptions{ window: true, address: ~u64(0) - 1, length: 2 }) {
		assert false
	}
	result := diff_programs(&img, &img, DiffOptions{ window: true, address: 0x1000, length: 2 }) or { panic(err) }
	assert result.compared_bytes == 2 && result.changed_bytes == 0
}
