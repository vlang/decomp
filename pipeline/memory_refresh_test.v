module pipeline

import image

fn test_memory_refresh_compares_clipped_regex_matches_past_the_preview() {
	old := []u8{len: 66000, init: `a`}
	mut fresh := old.clone()
	fresh[65999] = `b`
	before := image.Image{ data: old }
	after := image.Image{ data: fresh }
	value := refresh_memory_match(&before, &after, &MemoryRefreshMatch{
		address:  'file:0x0'
		length:   66000
		encoding: 'regex'
	}) or { panic(err) }
	assert value.hex.len == 512 && value.hex == value.previous_hex
	assert value.value.ends_with('…') && value.changed && value.comparison > 0
}

fn test_memory_refresh_compares_numeric_values_with_original_format() {
	before := image.Image{ data: [u8(1), 0, 0, 0, 0, 0, 0, 0] }
	after := image.Image{ data: [u8(0), 0xff, 0, 0, 0, 0, 0, 0x80] }
	query := MemoryRefreshMatch{ address: 'file:0x0', length: 2, encoding: 'decimal', width: 16 }
	signed := refresh_memory_match(&before, &after, &query) or { panic(err) }
	assert signed.hex == '00ff' && signed.value == '-256' && signed.comparison < 0 && signed.changed
	unsigned := refresh_memory_match(&before, &after, &MemoryRefreshMatch{ ...query, unsigned: true }) or { panic(err) }
	assert unsigned.value == '65280' && unsigned.comparison > 0
	big := refresh_memory_match(&before, &after, &MemoryRefreshMatch{ ...query, byte_order: 'big' }) or { panic(err) }
	assert big.value == '255' && big.comparison < 0
	zero := refresh_memory_match(&before, &after, &MemoryRefreshMatch{
		address:  'file:0x4'
		length:   4
		encoding: 'float'
	}) or { panic(err) }
	assert zero.comparison == 0 && zero.changed && zero.value == '-0.0'
}

fn test_memory_comparison_rebases_addresses_and_preserves_the_refresh_snapshot() {
	source := Session{
		img: image.Image{
			data:       [u8(1), 0, 7, 0]
			image_base: 0x1000
			mappings:   [image.Mapping{ va: 0x1000, size: 2, file_size: 2 }]
		}
	}
	mut state := MemoryRefreshState{
		previous:  image.Image{
			data:       [u8(2), 0, 8, 0]
			image_base: 0x1000
			mappings:   [image.Mapping{ va: 0x1000, size: 2, file_size: 2 }]
		}
		pending:   image.Image{
			data:       [u8(3), 0, 9, 0]
			image_base: 0x4000
			mappings:   [image.Mapping{ va: 0x4000, size: 2, file_size: 2 }]
		}
		comparing: true
		ready:     true
	}
	matches := [
		MemoryRefreshMatch{ address: '0x1000', length: 2, encoding: 'decimal', width: 16, refreshed: true },
		MemoryRefreshMatch{ address: 'file:0x2', length: 1 },
		MemoryRefreshMatch{ address: '0x1001', length: 2 },
		MemoryRefreshMatch{ address: 'file:0x1', length: 1 },
	]
	rows := state.read(&source, &matches) or { panic(err) }
	assert rows[0].target_address == '0x4000' && rows[0].value == '3' && rows[0].previous_hex == '0200'
	assert rows[1].target_address == 'file:0x2' && rows[1].hex == '09' && rows[1].previous_hex == '07'
	assert rows[2].target_address == '' && rows[3].target_address == ''
	state.finish() or { panic(err) }
	assert state.previous.image_base == 0x1000 && state.previous.data[0] == 2
}
