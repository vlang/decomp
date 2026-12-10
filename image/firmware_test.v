// vtest vflags: -ownership
module image

fn test_raw_firmware_requires_explicit_target_and_checked_entry() {
	bytes := [u8(0xb8), 42, 0, 0, 0, 0xc3]
	img := parse_with_options(bytes.clone(), &LoadOptions{ format: 'raw', architecture: 'x86_64', base: 0x1000, has_base: true })!
	assert img.format == .raw
	assert img.arch == .x86_64
	assert img.abi == .sysv
	assert img.entry == 0x1000
	assert img.source_bytes() == bytes
	assert img.bytes_at(0x1000, 6)! == bytes
	assert img.mapping_at(0x1006) == none
	for options in [
		LoadOptions{ format: 'raw', base: 0x1000, has_base: true },
		LoadOptions{ format: 'raw', architecture: 'x86_64' },
		LoadOptions{ format: 'raw', architecture: 'mips', base: 0x1000, has_base: true },
		LoadOptions{ format: 'raw', architecture: 'aarch64', abi: 'win64', base: 0x1000, has_base: true },
		LoadOptions{ format: 'raw', architecture: 'aarch64', base: 0x1000, has_base: true, byte_order: 'big' },
		LoadOptions{ format: 'raw', architecture: 'x86_64', base: ~u64(0) - 3, has_base: true },
		LoadOptions{ format: 'raw', architecture: 'x86_64', base: 0x1000, has_base: true, entry: 0x2000, has_entry: true },
		LoadOptions{ format: 'raw', architecture: 'aarch64', base: 0x1001, has_base: true },
	] {
		if _ := parse_with_options(bytes.clone(), &options) {
			assert false, 'invalid firmware target was accepted'
		}
	}
	zero := parse_with_options([u8(0xc3)], &LoadOptions{ format: 'raw', architecture: 'x86_64', has_base: true })!
	assert zero.entry_present && zero.entry == 0
	assert zero.is_executable(0)
}

fn test_ihex_sparse_ranges_join_adjacent_records_and_keep_source_identity() {
	source := ':02000004FFFEFD\n:01000000C33C\n:020000040001F9\n:02100000B82A0C\n:04100200000000C327\n:0400000500011000E6\n:00000001FF\n'
	img := parse_with_options(source.bytes(), &LoadOptions{ format: 'ihex', architecture: 'x86_64' })!
	assert img.format == .ihex
	assert img.entry == 0x11000
	assert img.image_base == 0x11000
	assert img.data.len == 7
	assert img.source_bytes().bytestr() == source
	assert img.source_size() == source.len
	assert img.mappings.len == 2
	assert img.mappings[0].size == 6
	assert img.mappings[1].va == 0xfffe0000
	assert img.bytes_at(0x11000, 6)! == [u8(0xb8), 42, 0, 0, 0, 0xc3]
	assert img.read_u8(0xfffe0000)? == 0xc3
	assert img.read_u8(0x11006) == none
	assert img.read_u8(0x80000000) == none
}

fn test_ihex_rejects_corruption_overlap_bad_framing_and_missing_entry() {
	valid := ':06100000B82A000000C345\n:00000001FF\n'
	options := LoadOptions{ format: 'ihex', architecture: 'x86_64', entry: 0x1000, has_entry: true }
	assert parse_with_options(valid.bytes(), &options)!.entry == 0x1000
	for invalid in [
		valid.replace('C345', 'C344'),
		valid.replace('B8', 'BG'),
		valid.replace(':06', ':05'),
		valid.replace(':00000001FF\n', ''),
		valid + ':00000001FF\n',
		':06100000B82A000000C345\n' + valid,
		':00000006FA\n' + valid,
		':00000101FE\n',
		':01000001FE01\n',
	] {
		if _ := parse_with_options(invalid.bytes(), &options) {
			assert false, 'malformed Intel HEX accepted: ${invalid}'
		}
	}
	if _ := parse_with_options(valid.bytes(), &LoadOptions{ format: 'ihex', architecture: 'x86_64' }) {
		assert false, 'missing entry was guessed'
	}
	if _ := parse_with_options(valid.bytes(), &LoadOptions{ format: 'ihex', architecture: 'x86_64', base: 0, has_base: true, entry: 0x1000, has_entry: true }) {
		assert false, 'absolute Intel HEX addresses were silently rebased'
	}
}

fn test_srecord_data_count_termination_width_and_arm64_bytes() {
	source := 'S0030000FC\nS30D10000000200080D2C0035FD678\nS604000001FA\nS70510000000EA\n'
	img := parse_with_options(source.bytes(), &LoadOptions{ format: 'srec', architecture: 'aarch64', abi: 'windows_arm64' })!
	assert img.arch == .aarch64
	assert img.abi == .windows_arm64
	assert img.entry == 0x10000000
	assert img.read_u32(img.entry)? == 0xd2800020
	assert img.read_u32(img.entry + 4)? == 0xd65f03c0
	assert img.source_bytes().bytestr() == source
	for invalid in [
		source.replace('D678', 'D679'),
		source.replace('S604000001FA', 'S604000002F9'),
		source.replace('S70510000000EA', 'S9030000FC'),
		source + 'S70510000000EA\n',
		'S4090000000000000000F6\n',
	] {
		if _ := parse_with_options(invalid.bytes(), &LoadOptions{ format: 'srec', architecture: 'aarch64' }) {
			assert false, 'malformed S-record accepted: ${invalid}'
		}
	}
	unterminated := 'S1091000B82A000000C341\n'
	assert parse_with_options(unterminated.bytes(), &LoadOptions{ format: 'srec', architecture: 'x86_64', entry: 0x1000, has_entry: true })!.entry == 0x1000
	if _ := parse_with_options(unterminated.bytes(), &LoadOptions{ format: 'srec', architecture: 'x86_64' }) {
		assert false
	}
}

fn fixture_extension_loader(data []u8, options &LoadOptions) !Image {
	if data.len < 4 || data[..4].bytestr() != 'WRAP' { return error('missing wrapper') }
	return parse_with_options(data[4..].clone(), &LoadOptions{ ...options, format: 'raw' })
}

fn invalid_extension_loader(data []u8, options &LoadOptions) !Image {
	return Image{ data: data, mappings: [Mapping{ va: 0x1000, size: 3, file_size: 3 }] }
}

fn test_registered_loader_runs_and_validates_memory_before_use() {
	mut registry := LoaderRegistry{}
	registry.register(LoaderExtension{ name: 'wrapped', api_version: loader_api_version, load: fixture_extension_loader })!
	options := LoadOptions{ format: 'wrapped', architecture: 'x86_64', base: 0x1000, has_base: true }
	data := 'WRAP'.bytes()
	mut source := data.clone()
	source << u8(0xc3)
	img := registry.parse(source.clone(), &options)!
	assert img.format == .extension
	assert img.loader_name == 'wrapped'
	assert img.source_bytes() == source
	assert img.bytes_at(0x1000, 1)! == [u8(0xc3)]
	if _ := registry.register(LoaderExtension{ name: 'wrapped', api_version: 1, load: fixture_extension_loader }) {
		assert false
	}
	if _ := registry.register(LoaderExtension{ name: 'raw', api_version: 1, load: fixture_extension_loader }) {
		assert false
	}
	if _ := registry.register(LoaderExtension{ name: 'future', api_version: 2, load: fixture_extension_loader }) {
		assert false
	}
	registry.register(LoaderExtension{ name: 'invalid', api_version: 1, load: invalid_extension_loader })!
	if _ := registry.parse([u8(1)], &LoadOptions{ format: 'invalid' }) {
		assert false, 'extension returned out-of-bounds backing'
	}
}
