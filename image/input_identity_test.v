// vtest vflags: -ownership
module image

fn test_firmware_input_identity_binds_interpretation_and_normalizes_aliases() {
	bytes := [u8(0xb8), 42, 0, 0, 0, 0xc3]
	options := LoadOptions{ format: 'raw', architecture: 'x86_64', base: 0x1000, has_base: true }
	img := parse_with_options(bytes.clone(), &options)!
	identity := img.input_identity()
	assert identity.len == 64
	assert img.requires_input_identity()
	alias := parse_with_options(bytes.clone(), &LoadOptions{ ...options, architecture: 'amd64', abi: 'sysv', entry: 0x1000, has_entry: true })!
	assert alias.input_identity() == identity
	for changed in [
		LoadOptions{ ...options, base: 0x2000 },
		LoadOptions{ ...options, abi: 'win64' },
		LoadOptions{ ...options, entry: 0x1001, has_entry: true },
	] {
		other := parse_with_options(bytes.clone(), &changed)!
		assert other.source_bytes() == img.source_bytes()
		assert other.input_identity() != identity
	}
	native := Image{ format: .elf }
	assert !native.requires_input_identity()
	assert native.input_identity().len == 64
}

fn test_input_identity_binds_mapping_permissions_and_custom_decoded_bytes() {
	first := Mapping{ va: 0x1000, size: 1, file_size: 1, readable: true, executable: true }
	second := Mapping{ va: 0x2000, size: 1, file_offset: 1, file_size: 1, readable: true }
	mut img := Image{
		format:        .extension
		loader_name:   'wrapped'
		data:          [u8(0xc3), 42]
		mappings:      [first, second]
		image_base:    0x1000
		entry:         0x1000
		entry_present: true
	}
	identity := img.input_identity()
	img.mappings = [second, first]
	assert img.input_identity() == identity
	img.mappings = [first, Mapping{ ...second, writable: true }]
	assert img.input_identity() != identity
	img.mappings = [first, second]
	img.data[1] = 43
	assert img.input_identity() != identity
	img.data[1] = 42
	img.loader_name = 'other'
	assert img.input_identity() != identity
}
