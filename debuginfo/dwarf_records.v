// SPDX-License-Identifier: MIT
module debuginfo

import libid

pub struct RecordField implements IClone {
pub:
	name   string
	offset u32
	typ    libid.DebugType
}

pub struct RecordLayout implements IClone {
pub:
	size      u32
	alignment u32
	fields    []RecordField
}

// Accept ordinary, byte-addressable scalar fields with natural alignment.
fn dwarf_record(file &[]u8, sections &map[string]Span, unit &Unit, index int, size Attr, mut refs DwarfReferences) ?RecordLayout {
	prefix := 'struct'
	if size.kind != .number || size.value == 0 || size.value > 65536 { return none }
	mut fields := []RecordField{}
	mut previous_end := u64(0)
	mut alignment := u64(1)
	mut names := map[string]bool{}
	for child in index + 1 .. unit.dies.len {
		die := unit.dies[child]
		if die.depth <= unit.dies[index].depth { break }
		if die.parent != index { continue }
		if die.tag != 0x0d || unit.attr(child, 0x0d) != none || unit.attr(child, 0x88) != none {
			return none
		}
		field := string_attr(file, sections, unit, child, 0x03)?
		if dwarf_tag(&field, &prefix).len == 0 || field in names { return none }
		offset := unit.attr(child, 0x38)?
		if offset.kind != .number || offset.value > size.value { return none }
		typ := entry_type(file, sections, unit, child, 0, mut refs)?
		if typ.scalar.bits !in [8, 16, 32, 64] { return none }
		width := u64(typ.scalar.bits / 8)
		if offset.value != ((previous_end + width - 1) & ~(width - 1)) || width > size.value - offset.value {
			return none
		}
		if width > alignment { alignment = width }
		previous_end = offset.value + width
		names[field.clone()] = true
		fields << RecordField{ name: field.clone(), offset: u32(offset.value), typ: typ.scalar.clone() }
	}
	if fields.len == 0 || size.value != ((previous_end + alignment - 1) & ~(alignment - 1)) {
		return none
	}
	if declared := unit.attr(index, 0x88) {
		if declared.value != alignment { return none }
	}
	return RecordLayout{ size: u32(size.value), alignment: u32(alignment), fields: fields }
}

fn collect_record(file &[]u8, sections &map[string]Span, unit &Unit, index int, mut refs DwarfReferences, mut info Info) {
	die := unit.dies[index]
	mut name_attr := Attr{ kind: .unsupported }
	mut size := Attr{ kind: .unsupported }
	for pos in die.first .. die.first + die.count {
		a := unit.attrs[pos]
		match a.name {
			0x03 { name_attr = a }
			0x0b { size = a }
			else {}
		}
	}
	if size.kind == .unsupported { return }
	raw := attr_string(file, sections, unit, name_attr) or { return }
	prefix := 'struct'
	name := dwarf_tag(&raw, &prefix)
	if name.len == 0 || name in refs.conflicting_records { return }
	record := dwarf_record(file, sections, unit, index, size, mut refs) or {
		info.records.delete(name)
		refs.conflicting_records[name] = true
		return
	}
	if old := info.records[name] {
		if old != record {
			info.records.delete(name)
			refs.conflicting_records[name] = true
		}
		return
	}
	info.records[name] = record.clone()
}
