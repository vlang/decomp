module debuginfo

import image
import libid
import os

fn recovery_command(args []string) {
	result := os.exec(args)
	assert result.exit_code == 0, result.output
}

fn recovery_source(dir &string) !string {
	path := os.join_path(*dir, 'recover.c')
	os.write_file(path, 'struct Pair { int left; double right; };\nvolatile int global_value = 4;\n__attribute__((noinline)) double recovered(struct Pair *pair, int amount) { volatile int saved = amount + global_value; return pair->right + saved; }\nlong long use_callback(long long (*callback)(long long), long long value) { return callback(value); }\nvoid use_void_callback(void (*callback)(double), double value) { callback(value); }\nint main(void) { struct Pair pair = {1, 2.5}; return (int)recovered(&pair, 3); }\n')!
	return path
}

fn recovered_function(info &Info) libid.DebugName {
	for f in info.functions { if f.name == 'recovered' { return f.clone() } }
	panic('missing recovered function: ${info.notes}')
}

fn test_compressed_sections_separate_debug_identity_and_local_storage() {
	dir := os.join_path(os.vtmp_dir(), 'decomp-debug-recovery-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := recovery_source(&dir)!
	binary := os.join_path(dir, 'program')
	recovery_command(['cc', '-O0', '-gdwarf-5', '-no-pie', source.clone(), '-o', binary.clone()])
	img := image.open(binary.clone())!
	original := read_dwarf(&img.data)!
	mut callbacks := 0
	for f in original.functions {
		if f.name !in ['use_callback', 'use_void_callback'] { continue }
		callbacks++
		assert f.params.len == 2
		assert f.params[0].scalar.kind == .pointer && f.params[0].scalar.bits == 64
		callable := f.params[0].callable
		assert callable.known && callable.normal_calling_convention && !callable.variadic
		assert callable.params.len == 1 && callable.params[0].bits == 64
		if f.name == 'use_callback' {
			assert !callable.result_void && callable.result_type.kind == .integer
		} else {
			assert callable.result_void && callable.params[0].kind == .floating
		}
	}
	assert callbacks == 2
	function := recovered_function(&original)
	assert function.result_type.kind == .floating && function.result_type.bits == 64
	assert function.locals.len >= 1
	mut found := false
	for variable in function.locals {
		if variable.name != 'saved' { continue }
		found = true
		assert variable.scalar.bits == 32 && variable.scalar.signed
		assert variable.locations.len == 1 && variable.locations[0].supported
		assert variable.locations[0].pieces[0].kind == .frame_offset
		assert variable.locations[0].start == function.address
		assert variable.locations[0].end == function.address + function.size
	}
	assert found
	assert function.frame_base.len == 1 && function.frame_base[0].supported
	assert function.frame_base[0].pieces[0].kind == .cfa_offset
	for kind in ['zlib', 'zlib-gnu'] {
		packed := os.join_path(dir, kind)
		recovery_command(['objcopy', '--compress-debug-sections=${kind}', binary.clone(),
			packed.clone()])
		bytes := os.read_bytes(packed)!
		assert has_dwarf(&bytes)
		info := read_dwarf(&bytes)!
		assert recovered_function(&info) == function
	}
	debug := os.join_path(dir, 'program.debug')
	recovery_command(['objcopy', '--only-keep-debug', binary.clone(), debug.clone()])
	recovery_command(['objcopy', '--strip-debug', binary.clone()])
	recovery_command(['objcopy', '--add-gnu-debuglink=${debug}', binary.clone()])
	stripped := image.open(binary.clone())!
	assert !has_dwarf(&stripped.data)
	empty := ''
	info := load(&stripped, &binary, &empty)!
	assert info.source == .dwarf && info.file == debug
	assert recovered_function(&info) == function
	mut corrupt := os.read_bytes(debug.clone())!
	corrupt[corrupt.len - 1] ^= 1
	os.write_file_array(debug, corrupt)!
	mismatch := load(&stripped, &binary, &empty)!
	assert mismatch.source == .none_
	assert mismatch.notes.any(it.contains('CRC or build ID differs'))
}

fn test_default_location_excludes_all_explicit_intervals() {
	raw := [
		libid.DebugLocation{ supported: true, pieces: [libid.DebugPiece{ kind: .register, register: 'rax' }] },
		libid.DebugLocation{ start: 0x1020, end: 0x1030, supported: true, pieces: [libid.DebugPiece{ kind: .register, register: 'rbx' }] },
		libid.DebugLocation{ start: 0x1040, end: 0x1050 },
	]
	scopes := [AddressRange{ start: 0x1000, end: 0x1060 }]
	locations := scoped_locations(&raw, &scopes, true)
	assert locations.len == 5
	assert locations[0].start == 0x1000 && locations[0].end == 0x1020
	assert locations[1].start == 0x1030 && locations[1].end == 0x1040
	assert locations[2].start == 0x1050 && locations[2].end == 0x1060
	assert locations[3].start == 0x1020 && locations[3].pieces[0].register == 'rbx'
	assert locations[4].start == 0x1040 && !locations[4].supported
	unknown := scoped_locations(&raw, &[AddressRange{}], true)
	assert !unknown[0].supported
}

fn test_dwarf64_split_table_headers() {
	mut strings := []u8{}
	recovery_put(mut strings, 0xffffffff, 4)
	recovery_put(mut strings, 4, 8)
	recovery_put(mut strings, 5, 2)
	recovery_put(mut strings, 0, 2)
	assert split_table_base(&strings, Span{0, strings.len}, false)? == 16
	mut locations := strings[..12].clone()
	locations[4] = 8
	recovery_put(mut locations, 5, 2)
	recovery_put(mut locations, 8, 1)
	recovery_put(mut locations, 0, 1)
	recovery_put(mut locations, 0, 4)
	assert split_table_base(&locations, Span{0, locations.len}, true)? == 20
}

fn test_split_and_type_units_resolve_to_source_types() {
	dir := os.join_path(os.vtmp_dir(), 'decomp-dwarf-units-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := recovery_source(&dir)!
	empty := ''
	for version in [4, 5] {
		binary := os.join_path(dir, 'split${version}')
		recovery_command(['cc', '-O0', '-gdwarf-${version}', '-gsplit-dwarf', '-no-pie',
			source.clone(), '-o', binary.clone()])
		img := image.open(binary.clone())!
		info := load(&img, &binary, &empty)!
		function := recovered_function(&info)
		assert function.params.len == 2, '${version}: ${function}'
		assert function.params[0].scalar.kind == .pointer && function.params[0].scalar.forward == 'struct Pair'
		assert function.params[1].name == 'amount' && function.params[1].scalar.bits == 32
		assert function.result_type.kind == .floating
		assert info.notes.len == 0, '${version}: ${info.notes}'
	}
	binary := os.join_path(dir, 'types')
	recovery_command(['cc', '-O0', '-gdwarf-4', '-fdebug-types-section',
		'-fno-eliminate-unused-debug-types', '-no-pie', source.clone(), '-o', binary.clone()])
	img := image.open(binary)!
	sections := elf_sections(&img.data)!
	assert sections.any(it.name == '.debug_types')
	info := read_dwarf(&img.data)!
	function := recovered_function(&info)
	assert function.params[0].scalar.kind == .pointer
	assert function.params[0].scalar.forward == 'struct Pair'
}

fn recovery_put(mut data []u8, value u64, width int) {
	for i in 0 .. width { data << u8(value >> (i * 8)) }
}

fn recovery_name(mut data []u8, name string) {
	bytes := name.bytes()
	data << bytes
	for _ in bytes.len .. 16 { data << u8(0) }
}

fn recovery_macho(elf &[]u8, uuid &[]u8) ![]u8 {
	sections := elf_sections(elf)!
	mut selected := []Section{}
	for section in sections {
		if section.name.starts_with('.debug_') { selected << section.clone() }
	}
	commands := 24 + 72 + selected.len * 80
	mut out := []u8{}
	for value in [u64(0xfeedfacf), 0x01000007, 3, 10, 2, u64(commands), 0, 0, 0x1b, 24] {
		recovery_put(mut out, value, 4)
	}
	out << *uuid
	recovery_put(mut out, 0x19, 4)
	recovery_put(mut out, u64(72 + selected.len * 80), 4)
	recovery_name(mut out, '__DWARF')
	for _ in 0 .. 4 { recovery_put(mut out, 0, 8) }
	for value in [u64(0), 0, u64(selected.len), 0] { recovery_put(mut out, value, 4) }
	mut offset := 32 + commands
	for section in selected {
		recovery_name(mut out, '__' + section.name[1..])
		recovery_name(mut out, '__DWARF')
		recovery_put(mut out, 0, 8)
		recovery_put(mut out, u64(section.span.end - section.span.start), 8)
		recovery_put(mut out, u64(offset), 4)
		for _ in 0 .. 7 { recovery_put(mut out, 0, 4) }
		offset += section.span.end - section.span.start
	}
	assert out.len == 32 + commands
	for section in selected { out << (*elf)[section.span.start..section.span.end] }
	return out
}

fn test_dsym_sections_require_matching_uuid() {
	dir := os.join_path(os.vtmp_dir(), 'decomp-dsym-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := recovery_source(&dir)!
	elf_path := os.join_path(dir, 'elf')
	recovery_command(['cc', '-O0', '-gdwarf-4', '-no-pie', source, '-o', elf_path.clone()])
	elf := os.read_bytes(elf_path)!
	path := os.join_path(dir, 'program')
	dsym_dir := '${path}.dSYM/Contents/Resources/DWARF'
	os.mkdir_all(dsym_dir)!
	dsym := os.join_path(dsym_dir, 'program')
	uuid := '0123456789abcdef'.bytes()
	bytes := recovery_macho(&elf, &uuid)!
	os.write_file_array(dsym.clone(), bytes)!
	empty := ''
	img := image.Image{ format: .macho, arch: .x86_64, build_id: uuid.hex() }
	info := load(&img, &path, &empty)!
	assert info.source == .dwarf && info.file == dsym
	assert recovered_function(&info).result_type.kind == .floating
	bad := image.Image{ format: .macho, arch: .x86_64, build_id: 'wrong' }
	rejected := load(&bad, &path, &empty)!
	assert rejected.source == .none_
	assert rejected.notes.any(it.contains('UUID differs'))
}

fn test_cross_unit_references_and_unknown_expressions_are_explicit() {
	bytes := 'double\x00'.bytes()
	input := DwarfInput{
		data:     bytes.clone()
		sections: {
			'.debug_info': Span{0, bytes.len}
		}
	}
	first := Unit{
		start:        0
		address_size: 8
		dies:         [Die{ offset: 0x10, tag: 0x2e, count: 1 }]
		attrs:        [Attr{ name: 0x49, kind: .external_reference, value: 0x50 }]
		by_offset:    {
			u64(0x10): 0
		}
	}
	second := Unit{
		start:        0x40
		address_size: 8
		dies:         [Die{ offset: 0x10, tag: 0x24, count: 3 }]
		attrs:        [
			Attr{ name: 3, kind: .string_inline, span: Span{0, 6} },
			Attr{ name: 0x3e, value: 4 },
			Attr{ name: 0x0b, value: 8 },
		]
		by_offset:    {
			u64(0x10): 0
		}
	}
	joined := resolve_units(&input, &[first, second])
	typ := type_text(&bytes, &input.sections, &joined, 0)
	assert typ.scalar.kind == .floating && typ.scalar.bits == 64
	unknown := [u8(0x50), 0x06]
	location := location_expression(&unknown, &input.sections, &Unit{ address_size: 8 }, Span{0, unknown.len}, 0x1000, 0x1004)
	assert !location.supported && location.expression == unknown && location.pieces.len == 0
	for expression in [
		// DW_OP_reg0; DW_OP_piece ((1 << 61) + 8). Multiplication by
		// eight used to wrap into an apparently valid 64-bit location.
		[u8(0x50), 0x93, 0x88, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x20],
		[u8(0x50), 0x93, 0], // An explicit zero-byte piece is not a whole register.
		[u8(0x50), 0x9d, 0, 0],
	] {
		invalid := location_expression(&expression, &input.sections, &Unit{ address_size: 8 }, Span{0, expression.len}, 0x1000, 0x1004)
		assert !invalid.supported && invalid.pieces.len == 0
		assert invalid.expression == expression
	}
	oversized := [u8(0x78), 0x9c, 3, 0, 0, 0, 0, 1]
	if _ := inflate_debug(&oversized, u64(max_debug_bytes) + 1) {
		assert false
	}
}
