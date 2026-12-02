// vtest vflags: -ownership
module image

import os

fn ihex_test_record(address u16, kind u8, bytes []u8) string {
	mut record := [u8(bytes.len), u8(address >> 8), u8(address), kind]
	record << bytes
	mut sum := u8(0)
	for byte in record { sum += byte }
	record << u8(0) - sum
	return ':' + record.hex().to_upper() + '\n'
}

fn srec_test_record(kind u8, address u32, bytes []u8) string {
	width := match kind {
		0, 1, 5, 9 { 2 }
		2, 6, 8 { 3 }
		else { 4 }
	}
	mut record := [u8(width + bytes.len + 1)]
	for i in 0 .. width { record << u8(address >> ((width - i - 1) * 8)) }
	record << bytes
	mut sum := u8(0)
	for byte in record { sum += byte }
	record << ~sum
	return 'S${kind}' + record.hex().to_upper() + '\n'
}

fn test_raw_firmware_explicit_target_permissions_and_zero_entry() {
	data := [u8(0xb8), 42, 0, 0, 0, 0xc3]
	img := parse_with_options(data.clone(), &LoadOptions{ loader: 'raw', arch: 'x86_64', entry: u64(0) })!
	assert img.format == .raw && img.arch == .x86_64 && img.abi == .sysv
	assert img.image_base == 0 && img.entry == 0
	assert img.entries.len == 1 && img.entries[0].address == 0
	assert img.functions.len == 1 && img.functions[0].address == 0
	assert img.mappings.len == 1 && img.mappings[0].size == 6
	assert img.read_u8(5)? == 0xc3
	assert img.source_bytes() == data
	assert img.source_size() == 6
	assert img.source_data.len == 0
	readonly := parse_with_options(data.clone(), &LoadOptions{ loader: 'raw', arch: 'x86_64', base: 0x8000, permissions: 'r' })!
	assert readonly.entries.len == 0 && readonly.functions.len == 0
	assert readonly.mappings[0].readable && !readonly.mappings[0].executable
	assert readonly.image_base == 0x8000 && readonly.read_u8(0x8005)? == 0xc3
	assert readonly.sections[0].kind == .readonly
	if _ := parse_with_options(data.clone(), &LoadOptions{}) {
		assert false, 'raw input was auto-detected'
	}
}

fn test_raw_firmware_rejects_missing_or_inconsistent_target_and_overflows() {
	for options in [
		LoadOptions{ loader: 'raw' },
		LoadOptions{ loader: 'raw', arch: 'mips' },
		LoadOptions{ loader: 'raw', arch: 'x86_64', abi: 'aapcs64' },
		LoadOptions{ loader: 'raw', arch: 'aarch64', abi: 'win64' },
		LoadOptions{ loader: 'raw', arch: 'aarch64', entry: u64(1) },
		LoadOptions{ loader: 'raw', arch: 'x86_64', base: ~u64(0) },
		LoadOptions{ loader: 'raw', arch: 'x86_64', entry: u64(8) },
		LoadOptions{ loader: 'raw', arch: 'x86_64', permissions: 'wx' },
		LoadOptions{ loader: 'raw', arch: 'x86_64', permissions: 'r', entry: u64(0) },
		LoadOptions{ loader: 'riscv', arch: 'x86_64' },
	] {
		if _ := parse_with_options([u8(0xc3), 0, 0, 0], &options) {
			assert false, 'invalid firmware load configuration was accepted: ${options}'
		}
	}
	if _ := parse_with_options([]u8{}, &LoadOptions{ loader: 'raw', arch: 'x86_64' }) {
		assert false, 'empty firmware was accepted'
	}
}

fn test_ihex_known_vector_preserves_original_source_and_checks_start() {
	text := ':06000000B82A000000C355\r\n:0400000500000000F7\r\n:00000001FF\r\n'
	img := parse_with_options(text.bytes(), &LoadOptions{ loader: 'ihex', arch: 'x86_64' })!
	assert img.data == [u8(0xb8), 42, 0, 0, 0, 0xc3]
	assert img.source_bytes() == text.bytes()
	assert img.source_size() == text.len
	assert img.image_base == 0 && img.entry == 0
	assert img.entries[0].address == 0 && img.warnings.len == 0
	assert img.mappings[0].file_offset == 0
}

fn test_ihex_extended_addresses_are_sparse_rebased_and_sorted() {
	text := ihex_test_record(0, 4, [u8(0xff), 0xff]) +
		ihex_test_record(0x100, 0, [u8(0xc3)]) +
		ihex_test_record(0, 4, [u8(0), 1]) +
		ihex_test_record(2, 0, [u8(3), 4]) +
		ihex_test_record(0, 0, [u8(1), 2]) +
		ihex_test_record(0, 5, [u8(0), 1, 0, 0]) +
		':00000001FF\n'
	img := parse_with_options(text.bytes(), &LoadOptions{ loader: 'ihex', arch: 'x86_64', base: 0x100000000 })!
	assert img.data == [u8(1), 2, 3, 4, 0xc3]
	assert img.mappings.len == 2
	assert img.image_base == 0x100010000 && img.entry == img.image_base
	assert img.mappings[0].size == 4 && img.mappings[1].size == 1
	assert img.mappings[1].va == 0x1ffff0100
	assert img.read_u8(0x100010003)? == 4
	assert img.read_u8(0x100010004) == none
	assert img.read_u8(0x1ffff0100)? == 0xc3
	if _ := img.bytes_at(0x100010003, 2) {
		assert false, 'sparse hole was zero-filled'
	}
}

fn test_ihex_segment_address_and_explicit_entry_override() {
	text := ihex_test_record(0, 2, [u8(0x12), 0x34]) +
		ihex_test_record(0x56, 0, [u8(0xc3), 0xc3]) +
		ihex_test_record(0, 3, [u8(0x12), 0x34, 0, 0x56]) +
		':00000001FF\n'
	img := parse_with_options(text.bytes(), &LoadOptions{ loader: 'ihex', arch: 'x86_64', entry: u64(0x12397) })!
	assert img.image_base == 0x12396 && img.entry == 0x12397
	assert img.read_u8(img.entry)? == 0xc3
}

fn test_ihex_corruption_and_truncation_are_errors() {
	good := ':06000000B82A000000C355\n:00000001FF\n'
	for text in [
		good.replace('C355', 'C354'),
		good.replace('B8', 'G8'),
		good.replace(':06', ':05'),
		good.replace(':00000001FF\n', ''),
		good + ':00000001FF\n',
		':00000001FF\n',
		':0000000000\n:00000001FF\n',
		ihex_test_record(0, 6, []u8{}) + ':00000001FF\n',
		ihex_test_record(0, 4, [u8(1)]) + good,
		ihex_test_record(1, 4, [u8(0), 1]) + good,
		ihex_test_record(0xffff, 0, [u8(1), 2]) + ':00000001FF\n',
		ihex_test_record(0, 0, [u8(1), 2]) + ihex_test_record(1, 0, [u8(2)]) + ':00000001FF\n',
		ihex_test_record(0, 5, [u8(0), 0, 0, 0]) + ihex_test_record(0, 5, [u8(0), 0, 0, 1]) + good,
		ihex_test_record(0, 5, [u8(0), 0, 0, 0x40]) + good,
	] {
		if _ := parse_with_options(text.bytes(), &LoadOptions{ loader: 'ihex', arch: 'x86_64' }) {
			assert false, 'corrupt Intel HEX was accepted: ${text}'
		}
	}
	for size in 0 .. 34 {
		if _ := parse_with_options(good[..size].bytes(), &LoadOptions{ loader: 'ihex', arch: 'x86_64' }) {
			assert false, 'truncated Intel HEX was accepted'
		}
	}
}

fn test_srec_known_vector_and_source_identity() {
	text := 'S1090000B82A000000C351\nS5030001FB\nS9030000FC\n'
	img := parse_with_options(text.bytes(), &LoadOptions{ loader: 'srec', arch: 'x86_64' })!
	assert img.data == [u8(0xb8), 42, 0, 0, 0, 0xc3]
	assert img.source_bytes() == text.bytes()
	assert img.entries.len == 1 && img.entries[0].address == 0
}

fn test_srec_full_address_widths_header_count_and_sparse_memory() {
	text := srec_test_record(0, 0, 'firmware'.bytes()) +
		srec_test_record(3, 0xffff0000, [u8(0xc3)]) +
		srec_test_record(2, 0x101234, [u8(1)]) +
		srec_test_record(1, 0x1234, [u8(2)]) +
		srec_test_record(6, 3, []u8{}) +
		srec_test_record(7, 0xffff0000, []u8{})
	img := parse_with_options(text.bytes(), &LoadOptions{ loader: 'srec', arch: 'x86_64', base: 0x100000000 })!
	assert img.data == [u8(2), 1, 0xc3]
	assert img.mappings.len == 3 && img.entry == 0x1ffff0000
	assert img.mappings[0].va == 0x100001234
	assert img.mappings[1].va == 0x100101234
	assert img.read_u8(0x1ffff0000)? == 0xc3
}

fn test_srec_rejects_checksum_count_overlap_and_missing_termination() {
	good := 'S1090000B82A000000C351\nS9030000FC\n'
	for text in [
		good.replace('C351', 'C350'),
		good.replace('S109', 'S108'),
		good.replace('B8', 'Z8'),
		good.replace('S9030000FC\n', ''),
		good + 'S9030000FC\n',
		'S9030000FC\n',
		srec_test_record(4, 0, []u8{}) + good,
		srec_test_record(0, 1, []u8{}) + good,
		srec_test_record(1, 0, [u8(1)]) + srec_test_record(5, 2, []u8{}) + srec_test_record(9, 0, []u8{}),
		srec_test_record(1, 0, [u8(1)]) + srec_test_record(5, 1, [u8(1)]) + srec_test_record(9, 0, []u8{}),
		srec_test_record(1, 0, [u8(1)]) + srec_test_record(5, 1, []u8{}) + good,
		srec_test_record(1, 0xffff, [u8(1), 2]) + srec_test_record(9, 0xffff, []u8{}),
		srec_test_record(1, 0, [u8(1), 2]) + srec_test_record(1, 1, [u8(2)]) + srec_test_record(9, 0, []u8{}),
		srec_test_record(2, 0, [u8(1)]) + srec_test_record(9, 0, []u8{}),
	] {
		if _ := parse_with_options(text.bytes(), &LoadOptions{ loader: 'srec', arch: 'x86_64' }) {
			assert false, 'corrupt S-record input was accepted: ${text}'
		}
	}
}

fn test_firmware_maximum_record_payloads_and_rebase_overflow() {
	payload := []u8{len: 255, init: 0x90}
	ihex := ihex_test_record(0, 0, payload.clone()) + ':00000001FF\n'
	ihex_img := parse_with_options(ihex.bytes(), &LoadOptions{ loader: 'ihex', arch: 'x86_64' })!
	assert ihex_img.data == payload
	srec := srec_test_record(1, 0, payload[..252].clone()) + srec_test_record(9, 0, []u8{})
	srec_img := parse_with_options(srec.bytes(), &LoadOptions{ loader: 'srec', arch: 'x86_64' })!
	assert srec_img.data.len == 252
	if _ := parse_with_options(ihex.bytes(), &LoadOptions{ loader: 'ihex', arch: 'x86_64', base: ~u64(0) - 100 }) {
		assert false, 'firmware rebase overflow was accepted'
	}
}

fn loader_test_invalid(data []u8, options &LoadOptions) !Image {
	return Image{ data: data, format: .custom, arch: .x86_64, abi: .sysv, mappings: [Mapping{ va: options.base, size: 16, file_size: 16, readable: true }] }
}

fn loader_test_valid(data []u8, options &LoadOptions) !Image {
	length := u64(data.len)
	return Image{ data: data, format: .custom, arch: .x86_64, abi: .sysv, image_base: options.base, mappings: [Mapping{ va: options.base, size: length, file_size: length, readable: true }] }
}

fn test_loader_extension_results_are_validated_before_use() {
	if _ := parse_using([u8(1)], &LoadOptions{}, loader_test_invalid) {
		assert false, 'custom loader returned out-of-bounds backing bytes'
	}
	img := parse_using([u8(7)], &LoadOptions{ base: 0x1000 }, loader_test_valid)!
	assert img.format == .custom && img.read_u8(0x1000)? == 7
	assert loader_catalogue().len == 6
}

fn test_mapping_lookup_keeps_unfinished_order_and_finalized_sparse_boundaries() {
	mut img := Image{
		mappings: [Mapping{ va: 0x3000, size: 0x10 }, Mapping{ va: 0x1000, size: 0x20 },
			Mapping{ va: 0, size: 1 }]
	}
	assert img.mapping_at(0x1001)?.va == 0x1000
	assert img.mapping_at(0)?.va == 0
	assert img.mapping_at(0x1020) == none
	img.finish()!
	assert img.mapping_at(0)?.size == 1
	assert img.mapping_at(1) == none
	assert img.mapping_at(0xfff) == none
	assert img.mapping_at(0x1000)?.size == 0x20
	assert img.mapping_at(0x101f)?.va == 0x1000
	assert img.mapping_at(0x1020) == none
	assert img.mapping_at(0x2fff) == none
	assert img.mapping_at(0x300f)?.va == 0x3000
	assert img.mapping_at(0x3010) == none
	assert img.mapping_at(~u64(0)) == none
}

fn test_firmware_project_configuration_cannot_silently_rebase_assertions() {
	dir := os.join_path(os.temp_dir(), 'decomp-loader-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	img := parse_with_options([u8(0xc3)], &LoadOptions{ loader: 'raw', arch: 'x86_64', base: 0x1000 })!
	if _ := verify_project_loader(dir.clone(), &img) {
		assert false, 'firmware config was not bound'
	}
	save_project_loader(dir.clone(), &img)!
	verify_project_loader(dir.clone(), &img)!
	changed := parse_with_options([u8(0xc3)], &LoadOptions{ loader: 'raw', arch: 'x86_64', base: 0x2000 })!
	if _ := verify_project_loader(dir.clone(), &changed) {
		assert false, 'changed load address reused assertions'
	}
	if _ := save_project_loader(dir.clone(), &changed) {
		assert false, 'loader configuration was overwritten'
	}
	if _ := verify_project_loader(dir.clone(), &Image{}) {
		assert false, 'firmware project accepted as native format'
	}
}
