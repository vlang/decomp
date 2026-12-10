module debuginfo

import image
import libid
import os

fn test_native_dwarf_versions_names_types_and_fixed_globals() {
	dir := os.join_path(os.vtmp_dir(), 'decomp-dwarf-${os.getpid()}')
	os.mkdir_all(dir)!
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'names.c')
	no_pdb := ''
	os.write_file(source, '
typedef const int *CountPtr;
volatile int global_count = 17;
double mix(CountPtr count, double factor) { return *count * factor + global_count; }
int varargs(int tag, ...) { return tag; }
static int internal(int delta) { return global_count + delta; }
int main(void) { return internal(varargs(3, 5)) + (int)mix((const int *)&global_count, 2.0); }
')!
	for version in [2, 4, 5] {
		path := os.join_path(dir, 'dwarf${version}')
		object := path + '.o'
		compiled := os.exec(['cc', '-O0', '-gdwarf-${version}', '-fno-eliminate-unused-debug-types',
			'-c', source.clone(), '-o', object.clone()])
		assert compiled.exit_code == 0, compiled.output
		linked := os.exec(['cc', object.clone(), '-o', path.clone()])
		assert linked.exit_code == 0, linked.output
		$if macos {
			dsym := os.exec(['dsymutil', path.clone()])
			assert dsym.exit_code == 0, dsym.output
		}
		img := image.open(path)!
		info := load(&img, &path, &no_pdb)!
		assert info.source == .dwarf
		assert info.notes.len == 0, info.notes.str()
		mut data := []u8{}
		mut inspect_sections := []Section{}
		if img.format == .macho {
			data = os.read_bytes(info.file)!
			for section in image.dsym_sections(&data, img.arch, &img.build_id)! {
				inspect_sections << Section{
					name: macho_debug_name(&section.name)
					span: Span{int(section.file_offset), int(section.file_offset + section.file_size)}
				}
			}
		} else {
			data = img.data.clone()
			inspect_sections = elf_sections(&data)!
		}
		inspect_spans := section_map(&inspect_sections)
		inspect_span := inspect_spans['.debug_info']
		mut inspect_reader := DwarfReader{ at: inspect_span.start, end: inspect_span.end }
		mut inspect_unit := unit_header(&data, mut inspect_reader)!
		parse_unit(&data, &inspect_spans, mut inspect_unit)!
		for entry, die in inspect_unit.dies {
			if die.tag != 0x2e { continue }
			if named := name_of(&data, &inspect_spans, &inspect_unit, entry, 0) {
				if named == 'mix' {
					type_attr := inspect_unit.attr(entry, 0x49) or { panic('mix has no DW_AT_type') }
					assert type_attr.kind == .reference, type_attr.str()
					assert type_attr.value in inspect_unit.by_offset, '${type_attr} ${inspect_unit.by_offset}'
				}
			}
		}
		mut found := map[string]bool{}
		for f in info.functions {
			found[f.name] = true
			assert img.is_executable(f.address)
			if f.name == 'mix' {
				assert f.params_known
				assert f.return_type == 'double', 'DWARF ${version}: ${f}'
				assert f.result_type.kind == .floating && f.result_type.bits == 64
				assert f.params.len == 2
				assert f.params[0].name == 'count'
				assert f.params[0].typ == 'CountPtr'
				assert f.params[0].class == .integer
				assert f.params[0].scalar.kind == .pointer
				assert f.params[0].scalar.spelling == 'int32_t const *'
				assert f.params[1].name == 'factor'
				assert f.params[1].typ == 'double'
				assert f.params[1].class == .floating
				assert f.params[1].scalar.spelling == 'double'
			}
			if f.name == 'varargs' {
				assert f.variadic
				assert f.params.len == 1
			}
		}
		for name in ['mix', 'varargs', 'internal', 'main'] {
			assert name in found
		}
		mut global_address := u64(0)
		for symbol in img.symbols {
			if symbol.name in ['global_count', '_global_count'] { global_address = symbol.address }
		}
		assert global_address != 0
		assert info.data_at(global_address)? == 'global_count'
		if img.format != .elf { continue }
		assert has_dwarf(&img.data)
		// Corrupt or truncate optional debug information without an unchecked read.
		sections := elf_sections(&img.data)!
		for section in sections {
			if !section.name.starts_with('.debug_') { continue }
			for at := section.span.start; at < section.span.end; at += 17 {
				mut changed := img.data.clone()
				changed[at] ^= 0xff
				read_dwarf(&changed) or { continue }
			}
		}
		for size := 0; size < img.data.len; size += 197 {
			prefix := img.data[..size].clone()
			read_dwarf(&prefix) or { continue }
		}
	}
}

fn test_indexed_forms_leb_bounds_and_range_lists() {
	// DW_FORM_strx3, addrx2, implicit_const, indirect->data2.
	data := [u8(0x56), 0x34, 0x12, 0xef, 0xbe, 0x05, 0x21, 0x43]
	unit := Unit{ version: 5, address_size: 8, offset_size: 4 }
	mut r := DwarfReader{ end: data.len }
	a := read_attr(&data, &unit, AttrSpec{ name: 3, form: 0x27 }, mut r, 0)!
	assert a.kind == .string_index && a.value == 0x123456
	b := read_attr(&data, &unit, AttrSpec{ name: 0x11, form: 0x2a }, mut r, 0)!
	assert b.kind == .address_index && b.value == 0xbeef
	c := read_attr(&data, &unit, AttrSpec{ name: 1, form: 0x21, implicit: -7 }, mut r, 0)!
	assert c.kind == .signed && i64(c.value) == -7
	d := read_attr(&data, &unit, AttrSpec{ name: 1, form: 0x16 }, mut r, 0)!
	assert d.value == 0x4321 && r.at == data.len
	overflow := []u8{len: 11, init: 0xff}
	mut bad := DwarfReader{ end: overflow.len }
	if _ := bad.uleb(&overflow) {
		assert false
	}
	mut bad_signed := DwarfReader{ end: overflow.len }
	if _ := bad_signed.sleb(&overflow) {
		assert false
	}
	// An offset-table entry points four bytes forward from rnglists_base.
	ranges := [u8(4), 0, 0, 0, 5, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 4, 0x20, 0x30, 0]
	sections := {
		'.debug_rnglists': Span{0, ranges.len}
	}
	assert first_range(&ranges, &sections, &unit, Attr{ kind: .range_index, value: 0 })? == 0x1020
	// A fixed location cannot silently accept another expression operation.
	location := [u8(0x03), 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0x9f]
	u := Unit{ address_size: 8, dies: [Die{ count: 1 }], attrs: [Attr{ name: 2, kind: .block, span: Span{0, location.len} }] }
	if _ := fixed_address(&location, &sections, &u, 0) {
		assert false
	}
}

fn test_cross_unit_references_and_recursive_types_stay_unknown() {
	file := [u8(0)]
	sections := map[string]Span{}
	unit := Unit{
		dies:      [Die{ tag: 0x0f, first: 0, count: 1 }, Die{ tag: 0x2e, first: 1, count: 1 }]
		attrs:     [Attr{ name: 0x49, kind: .reference, value: 1 },
			Attr{ name: 0x49, kind: .external_reference, value: 1 }]
		by_offset: {
			u64(1): 0
		}
	}
	typ := type_name(&file, &sections, &unit, 0, 0)
	assert typ.text.starts_with('?') && typ.text.len <= 12
	ret := type_text(&file, &sections, &unit, 1)
	assert ret.text == '?'
}

fn test_dwarf_location_ranges_and_pieces() {
	// DW_LLE_base_address, offset pairs, default location and terminator.
	bytes := [u8(6), 0x00, 0x10, 0, 0, 0, 0, 0, 0, 4, 0x10, 0x18, 2, 0x91, 0x78, 4, 0x18, 0x20,
		6, 0x51, 0x93, 4, 0x52, 0x93, 4, 5, 1, 0x50, 0]
	spans := {
		'.debug_loclists': Span{0, bytes.len}
	}
	unit := Unit{ version: 5, address_size: 8, offset_size: 4 }
	attr := Attr{ kind: .section_offset }
	locations := read_location_list(&bytes, &spans, &unit, attr, libid.DebugPiece{ kind: .cfa_relative })!
	assert locations.len == 3
	assert locations[0].start == 0x1010 && locations[0].end == 0x1018
	assert locations[0].pieces[0].kind == .cfa_relative && locations[0].pieces[0].offset == -8
	assert locations[1].start == 0x1018 && locations[1].end == 0x1020
	assert locations[1].pieces == [
		libid.DebugPiece{ kind: .register, register: 1, bits: 32 },
		libid.DebugPiece{ kind: .register, register: 2, bits: 32 },
	]
	assert locations[2].end == 0 && locations[2].pieces[0].register == 0
	for length in 0 .. bytes.len {
		truncated := bytes[..length].clone()
		if _ := read_location_list(&truncated, &spans, &unit, attr, libid.DebugPiece{}) {
			assert false, 'truncated location list accepted'
		}
	}
}

fn test_elf_dwarf_zlib_formats_and_invalid_sizes() {
	// zlib-compressed 'hello'.
	zlib_bytes := [u8(0x78), 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x06, 0x2c, 0x02,
		0x15]
	for legacy in [false, true] {
		mut bytes := if legacy {
			[u8(0x5a), 0x4c, 0x49, 0x42, 0, 0, 0, 0, 0, 0, 0, 5]
		} else {
			[u8(1), 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]
		}
		bytes << zlib_bytes
		section := Section{ name: '.debug_info', span: Span{0, bytes.len} }
		mut output := []u8{}
		append_debug_section(&bytes, &section, legacy, mut output)!
		assert output.clone().bytestr() == 'hello'
		bytes[if legacy { 11 } else { 8 }] = 6
		if _ := append_debug_section(&bytes, &section, legacy, mut output) {
			assert false, 'wrong decompressed length accepted'
		}
	}
}

fn test_types_referenced_by_section_offset_and_type_signature() {
	// Abbreviation 1 describes a signed, four-byte base type.
	file := [u8(1), 0x24, 0, 3, 8, 0x3e, 0x0b, 0x0b, 0x0b, 0, 0, 0, 1, `s`, 0, 5, 4]
	sections := {
		'.debug_abbrev': Span{0, 12}
	}
	header := Unit{ start: 12, body: 12, end: file.len, version: 4, address_size: 8, offset_size: 4, unit_type: 2 }
	mut refs := DwarfReferences{
		headers:    [header.clone()]
		type_units: [header.clone()]
		signatures: {
			u64(7): 0
		}
	}
	unit := Unit{}
	by_offset := referenced_type(&file, &sections, &unit, Attr{ kind: .section_reference, value: 12 }, 0, mut refs)
	by_signature := referenced_type(&file, &sections, &unit, Attr{ kind: .type_signature, value: 7 }, 0, mut refs)
	assert by_offset.scalar.kind == .integer && by_offset.scalar.bits == 32 && by_offset.scalar.signed
	assert by_offset == by_signature
	unresolved := referenced_type(&file, &sections, &unit, Attr{ kind: .type_signature, value: 8 }, 0, mut refs)
	assert unresolved.scalar.kind == .unknown
}
