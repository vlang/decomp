// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module debuginfo

import image

enum AttrKind {
	number
	signed
	address
	string_inline
	string_offset
	line_string
	string_index
	address_index
	reference
	external_reference
	signature_reference
	supplementary_reference
	location_index
	block
	range_index
	unsupported
}

struct Attr {
	name  u64
	kind  AttrKind
	value u64
	span  Span
}

struct Die {
	offset u64
	tag    u64
	parent int = -1
	depth  int
	first  int
	count  int
	unit   int = -1
}

struct Unit implements IClone {
mut:
	start          int
	end            int
	body           int
	version        int
	address_size   int
	offset_size    int
	abbrev_offset  u64
	unit_type      u64
	attrs          []Attr
	dies           []Die
	by_offset      map[u64]int
	string_base    u64
	address_base   u64
	range_base     u64
	low_pc         u64
	location_base  u64
	type_signature u64
	type_offset    u64
	dwo_id         u64
	arch           image.Arch
	contexts       []UnitContext
}

fn unit_header(file &[]u8, mut r DwarfReader) !Unit {
	return unit_header_kind(file, mut r, false)
}

fn unit_header_kind(file &[]u8, mut r DwarfReader, type_section bool) !Unit {
	start := r.at
	mut length := r.unsigned(file, 4)!
	mut offset_size := 4
	if length == 0xffffffff {
		offset_size = 8
		length = r.unsigned(file, 8)!
	} else if length >= 0xfffffff0 {
		return error('reserved DWARF initial length')
	}
	if length > u64(r.end - r.at) { return error('DWARF unit extends beyond .debug_info') }
	end := r.at + int(length)
	mut h := DwarfReader{ at: r.at, end: end }
	r.at = end
	version := int(h.unsigned(file, 2)!)
	if version < 2 || version > 5 { return error('unsupported DWARF version ${version}') }
	mut unit_type := u64(1)
	mut address_size := 0
	mut abbrev_offset := u64(0)
	mut signature := u64(0)
	mut type_offset := u64(0)
	mut dwo_id := u64(0)
	if version == 5 {
		unit_type = h.unsigned(file, 1)!
		address_size = int(h.unsigned(file, 1)!)
		abbrev_offset = h.unsigned(file, offset_size)!
		match unit_type {
			1, 3 {}
			2, 6 {
				signature = h.unsigned(file, 8)!
				type_offset = h.unsigned(file, offset_size)!
			}
			4, 5 { dwo_id = h.unsigned(file, 8)! }
			else { return error('unknown DWARF unit type ${unit_type}') }
		}
	} else {
		abbrev_offset = h.unsigned(file, offset_size)!
		address_size = int(h.unsigned(file, 1)!)
		if type_section {
			unit_type = 2
			signature = h.unsigned(file, 8)!
			type_offset = h.unsigned(file, offset_size)!
		}
	}
	if address_size !in [4, 8] { return error('unsupported DWARF address size ${address_size}') }
	return Unit{ start: start, end: end, body: h.at, version: version, unit_type: unit_type, address_size: address_size, offset_size: offset_size, abbrev_offset: abbrev_offset, type_signature: signature, type_offset: type_offset, dwo_id: dwo_id }
}

fn read_attr(file &[]u8, unit &Unit, spec AttrSpec, mut r DwarfReader, depth int) !Attr {
	if depth > 8 { return error('DWARF indirect form nesting limit') }
	mut kind := AttrKind.number
	mut value := u64(0)
	mut span := Span{}
	match spec.form {
		0x01 {
			kind = .address
			value = r.unsigned(file, unit.address_size)!
		}
		0x03, 0x04, 0x09, 0x0a, 0x18 {
			size := match spec.form {
				0x03 { r.unsigned(file, 2)! }
				0x04 { r.unsigned(file, 4)! }
				0x0a { r.unsigned(file, 1)! }
				else { r.uleb(file)! }
			}
			span = r.skip(size)!
			kind = .block
		}
		0x05 { value = r.unsigned(file, 2)! }
		0x06 { value = r.unsigned(file, 4)! }
		0x07 { value = r.unsigned(file, 8)! }
		0x08 {
			kind = .string_inline
			span = r.cstring(file)!
		}
		0x0b, 0x0c { value = r.unsigned(file, 1)! }
		0x0d {
			kind = .signed
			value = u64(r.sleb(file)!)
		}
		0x0e {
			kind = .string_offset
			value = r.unsigned(file, unit.offset_size)!
		}
		0x0f { value = r.uleb(file)! }
		0x10 {
			kind = .external_reference
			value = r.unsigned(file, if unit.version == 2 {
				unit.address_size
			} else {
				unit.offset_size
			})!
		}
		0x11, 0x12, 0x13, 0x14 {
			kind = .reference
			value = r.unsigned(file, 1 << int(spec.form - 0x11))!
		}
		0x15 {
			kind = .reference
			value = r.uleb(file)!
		}
		0x16 {
			form := r.uleb(file)!
			if form == 0x21 { return error('implicit constant cannot use indirect form') }
			return read_attr(file, unit, AttrSpec{ name: spec.name, form: form }, mut r, depth + 1)
		}
		0x17 { value = r.unsigned(file, unit.offset_size)! }
		0x19 { value = 1 }
		0x1a, 0x1f02 {
			kind = .string_index
			value = r.uleb(file)!
		}
		0x1b, 0x1f01 {
			kind = .address_index
			value = r.uleb(file)!
		}
		0x1c {
			kind = .supplementary_reference
			value = r.unsigned(file, 4)!
		}
		0x1d, 0x1f20, 0x1f21 {
			kind = .unsupported
			value = r.unsigned(file, unit.offset_size)!
		}
		0x1e {
			kind = .unsupported
			span = r.skip(16)!
		}
		0x1f {
			kind = .line_string
			value = r.unsigned(file, unit.offset_size)!
		}
		0x20, 0x24 {
			kind = if spec.form == 0x20 {
				AttrKind.signature_reference
			} else {
				AttrKind.supplementary_reference
			}
			value = r.unsigned(file, 8)!
		}
		0x21 {
			kind = .signed
			value = u64(spec.implicit)
		}
		0x22 {
			kind = .location_index
			value = r.uleb(file)!
		}
		0x23 {
			kind = .range_index
			value = r.uleb(file)!
		}
		0x25, 0x26, 0x27, 0x28 {
			kind = .string_index
			value = r.unsigned(file, int(spec.form - 0x24))!
		}
		0x29, 0x2a, 0x2b, 0x2c {
			kind = .address_index
			value = r.unsigned(file, int(spec.form - 0x28))!
		}
		else { return error('unsupported DWARF attribute form 0x${spec.form:x}') }
	}
	return Attr{ name: spec.name, kind: kind, value: value, span: span }
}

fn parse_unit(file &[]u8, sections &map[string]Span, mut unit Unit) ! {
	table := abbreviations(file, sections['.debug_abbrev'], unit.abbrev_offset)!
	mut r := DwarfReader{ at: unit.body, end: unit.end }
	mut parents := []int{}
	for r.at < r.end {
		offset := u64(r.at - unit.start)
		code := r.uleb(file)!
		if code == 0 {
			if parents.len == 0 { break }
			parents.delete_last()
			continue
		}
		if code !in table { return error('missing DWARF abbreviation ${code}') }
		// A table entry owns its attribute list and is reused by many DIEs.
		// Keep the table's owner intact when materializing the optional lookup.
		abbrev := table[code].clone()
		first := unit.attrs.len
		for spec in abbrev.attrs { unit.attrs << read_attr(file, unit, spec, mut r, 0)! }
		index := unit.dies.len
		unit.dies << Die{
			offset: offset
			tag:    abbrev.tag
			parent: if parents.len > 0 {
				parents.last()
			} else {
				-1
			}
			depth:  parents.len
			first:  first
			count:  unit.attrs.len - first
		}
		unit.by_offset[offset] = index
		if abbrev.children {
			if parents.len >= 4096 { return error('DWARF entry nesting limit') }
			parents << index
		}
	}
	if unit.dies.len > 0 {
		unit.string_base = unit.attr(0, 0x72) or { Attr{} }.value
		unit.address_base = unit.attr(0, 0x73) or { unit.attr(0, 0x2133) or { Attr{} } }.value
		unit.range_base = unit.attr(0, 0x74) or { Attr{} }.value
		unit.location_base = unit.attr(0, 0x8c) or { Attr{} }.value
		if unit.dwo_id == 0 { unit.dwo_id = unit.attr(0, 0x2131) or { Attr{} }.value }
		if unit.unit_type in [u64(5), 6] {
			if unit.attr(0, 0x74) == none {
				unit.range_base = split_table_base(file, sections['.debug_rnglists'], true) or { 0 }
			}
			if unit.attr(0, 0x8c) == none {
				unit.location_base = split_table_base(file, sections['.debug_loclists'], true) or { 0 }
			}
		}
		if unit.unit_type in [u64(5), 6] && unit.attr(0, 0x72) == none {
			unit.string_base = split_table_base(file, sections['.debug_str_offsets'], false) or { 0 }
		}
		if low := unit.attr(0, 0x11) {
			unit.low_pc = attr_address(file, sections, unit, low) or { 0 }
		}
	}
}

fn (unit &Unit) attr(index int, name u64) ?Attr {
	if index < 0 || index >= unit.dies.len { return none }
	die := unit.dies[index]
	for at in die.first .. die.first + die.count {
		if unit.attrs[at].name == name { return unit.attrs[at] }
	}
	return none
}

fn (unit &Unit) referenced(index int, name u64) ?int {
	a := unit.attr(index, name)?
	if a.kind != .reference { return none }
	return unit.by_offset[a.value] or { return none }
}

fn attr_address(file &[]u8, sections &map[string]Span, unit &Unit, a Attr) ?u64 {
	if a.kind == .address { return a.value }
	if a.kind == .address_index {
		return indexed_at(file, sections['.debug_addr'], unit.address_base, a.value, unit.address_size)
	}
	return none
}

fn attr_string(file &[]u8, sections &map[string]Span, unit &Unit, a Attr) ?string {
	match a.kind {
		.string_inline {
			if a.span.start < a.span.end { return file[a.span.start..a.span.end].bytestr() }
		}
		.string_offset { return string_at(file, sections['.debug_str'], a.value) }
		.line_string { return string_at(file, sections['.debug_line_str'], a.value) }
		.string_index {
			offset := indexed_at(file, sections['.debug_str_offsets'], unit.string_base, a.value, unit.offset_size)?
			return string_at(file, sections['.debug_str'], offset)
		}
		else {}
	}
	return none
}

fn split_table_base(file &[]u8, span Span, locations bool) ?u64 {
	if span.start < 0 || span.end > file.len || span.end - span.start < 4 { return none }
	mut r := DwarfReader{ at: span.start, end: span.end }
	mut length := r.unsigned(file, 4) or { return none }
	if length == 0xffffffff { length = r.unsigned(file, 8) or { return none } }
	if length > u64(r.end - r.at) { return none }
	limit := r.at + int(length)
	if (r.unsigned(file, 2) or { return none }) != 5 { return none }
	if locations {
		width := r.unsigned(file, 1) or { return none }
		segments := r.unsigned(file, 1) or { return none }
		if width !in [u64(4), 8] || segments != 0 { return none }
		_ = r.unsigned(file, 4) or { return none }
	} else {
		_ = r.unsigned(file, 2) or { return none }
	}
	if r.at > limit { return none }
	return u64(r.at - span.start)
}
