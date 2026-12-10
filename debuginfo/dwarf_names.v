// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
// Native translation of fd-names/dwarf.rs name, scope, and C type reconstruction.
module debuginfo

import libid

fn string_attr(file &[]u8, sections &map[string]Span, unit &Unit, index int, name u64) ?string {
	a := unit.attr(index, name)?
	return attr_string(file, sections, unit, a)
}

fn name_of(file &[]u8, sections &map[string]Span, unit &Unit, index int, depth int) ?string {
	mut refs := DwarfReferences{}
	return resolved_name(file, sections, unit, index, depth, mut refs)
}

fn resolved_name(file &[]u8, sections &map[string]Span, unit &Unit, index int, depth int, mut refs DwarfReferences) ?string {
	if depth > 4 { return none }
	for name in [u64(0x6e), u64(0x2007), u64(0x03)] {
		if text := string_attr(file, sections, unit, index, name) { return text.clone() }
	}
	for attr in [u64(0x47), u64(0x31)] {
		if referenced := unit.referenced(index, attr) {
			if text := resolved_name(file, sections, unit, referenced, depth + 1, mut refs) {
				return text.clone()
			}
		} else if reference := unit.attr(index, attr) {
			if target, offset := refs.target(reference) {
				mut external := target.clone()
				parse_unit(file, sections, mut external) or { continue }
				external_index := external.by_offset[offset] or { continue }
				if text := resolved_name(file, sections, &external, external_index, depth + 1, mut refs) {
					return text.clone()
				}
			}
		}
	}
	return none
}

struct TypeText implements IClone {
	text    string
	class   libid.ParamClass = .other
	scalar  libid.DebugType
	pointee string
	record  string
}

fn dwarf_scalar(encoding u64, size u64) libid.DebugType {
	width := int(size * 8)
	if encoding == 4 && size in [u64(4), 8] {
		return libid.DebugType{
			kind:     .floating
			bits:     width
			spelling: if size == 4 {
				'float'
			} else {
				'double'
			}
		}
	}
	if encoding == 2 && size == 1 {
		return libid.DebugType{ kind: .boolean, bits: 8, spelling: 'bool' }
	}
	if encoding in [u64(5), 6, 7, 8] && size in [u64(1), 2, 4, 8, 16] {
		signed := encoding in [u64(5), 6]
		if size == 16 {
			return libid.DebugType{
				kind:     .integer
				bits:     128
				signed:   signed
				spelling: if signed {
					'__int128'
				} else {
					'unsigned __int128'
				}
			}
		}
		prefix := if signed { 'int' } else { 'uint' }
		return libid.DebugType{ kind: .integer, bits: width, signed: signed, spelling: '${prefix}${width}_t' }
	}
	return libid.DebugType{}
}

fn dwarf_tag(name &string, prefix &string) string {
	if name.len == 0 || name.len > 128 || (*name)[0].is_digit() { return '' }
	for c in name.bytes() { if !c.is_alnum() && c != `_` { return '' } }
	// C keywords and builtin names can occur in metadata from other languages.
	if *name in ['void', 'int', 'char', 'float', 'double', 'bool', 'short', 'long', 'unsigned',
		'signed', 'struct', 'union', 'enum', 'const', 'volatile', 'restrict', 'auto', 'break',
		'case', 'continue', 'default', 'do', 'else', 'extern', 'for', 'goto', 'if', 'inline', 'register',
		'return', 'sizeof', 'static', 'switch', 'typedef', 'while', 'true', 'false'] || name.starts_with('_') {
		return ''
	}
	return '${*prefix} ${*name}'
}

fn dwarf_indirect(tag u64, pointee &TypeText, missing bool, width u64) libid.DebugType {
	inner := &pointee.scalar
	if tag == 0x0f && width == 8 {
		if missing { return libid.DebugType{ kind: .pointer, bits: 64, spelling: 'void *' } }
		if pointee.record.len > 0 {
			return libid.DebugType{ kind: .pointer, bits: 64, spelling: '${pointee.pointee} *', forward: pointee.record.clone() }
		}
		if inner.spelling.len == 0 { return libid.DebugType{} }
		return libid.DebugType{ kind: .pointer, bits: 64, spelling: '${inner.spelling} *', forward: inner.forward.clone() }
	}
	if tag in [u64(0x26), 0x35] && inner.spelling.len > 0 {
		qualifier := if tag == 0x26 { 'const' } else { 'volatile' }
		return libid.DebugType{ kind: inner.kind, bits: inner.bits, signed: inner.signed, spelling: '${inner.spelling} ${qualifier}', forward: inner.forward.clone() }
	}
	return libid.DebugType{}
}

fn type_text(file &[]u8, sections &map[string]Span, unit &Unit, index int) TypeText {
	mut refs := DwarfReferences{}
	return entry_type(file, sections, unit, index, 0, mut refs) or {
		TypeText{ text: if unit.dies[index].tag == 0x2e { 'void' } else { '' } }
	}
}

fn entry_type(file &[]u8, sections &map[string]Span, unit &Unit, index int, depth int, mut refs DwarfReferences) ?TypeText {
	if depth > 8 { return none }
	if attr := unit.attr(index, 0x49) {
		return referenced_type(file, sections, unit, attr, depth, mut refs)
	}
	for key in [u64(0x31), u64(0x47)] {
		attr := unit.attr(index, key) or { continue }
		if target := unit.referenced(index, key) {
			if typ := entry_type(file, sections, unit, target, depth + 1, mut refs) {
				return typ.clone()
			}
		} else if header, offset := refs.target(attr) {
			mut external := header.clone()
			parse_unit(file, sections, mut external) or { continue }
			target := external.by_offset[offset] or { continue }
			if typ := entry_type(file, sections, &external, target, depth + 1, mut refs) {
				return typ.clone()
			}
		}
	}
	return none
}

fn referenced_type(file &[]u8, sections &map[string]Span, unit &Unit, attr Attr, depth int, mut refs DwarfReferences) TypeText {
	if depth > 8 { return TypeText{ text: '?' } }
	if attr.kind == .reference {
		target := unit.by_offset[attr.value] or { return TypeText{ text: '?' } }
		return resolved_type(file, sections, unit, target, depth, mut refs)
	}
	header, offset := refs.target(attr) or { return TypeText{ text: '?' } }
	key := (u64(header.start) + offset) * 16 + u64(depth)
	if cached := refs.types[key] { return cached.clone() }
	mut external := header.clone()
	parse_unit(file, sections, mut external) or { return TypeText{ text: '?' } }
	target := external.by_offset[offset] or { return TypeText{ text: '?' } }
	typ := resolved_type(file, sections, &external, target, depth, mut refs)
	refs.types[key] = typ.clone()
	return typ
}

fn type_name(file &[]u8, sections &map[string]Span, unit &Unit, index int, depth int) TypeText {
	mut refs := DwarfReferences{}
	return resolved_type(file, sections, unit, index, depth, mut refs)
}

fn dwarf_vector_width(unit &Unit, index int, elem &libid.DebugType) ?int {
	if elem.kind !in [.integer, .floating] || elem.bits !in [8, 16, 32, 64] {
		return none
	}
	marker := unit.attr(index, 0x2107)?
	if marker.value != 1 || index + 1 >= unit.dies.len || unit.dies[index + 1].parent != index
		|| unit.dies[index + 1].tag != 0x21 {
		return none
	}
	subrange := index + 1
	if subrange + 1 < unit.dies.len && unit.dies[subrange + 1].parent == index { return none }
	lower := unit.attr(subrange, 0x22) or { Attr{} }
	if lower.value != 0 { return none }
	count := if length := unit.attr(subrange, 0x37) {
		if length.kind != .number { return none }
		length.value
	} else {
		last := unit.attr(subrange, 0x2f)?
		if last.kind !in [.number, .signed] || last.value >= 64 { return none }
		last.value + 1
	}
	if count == 0 || count > 64 { return none }
	bits := int(count) * elem.bits
	if bits !in [64, 128, 256, 512] { return none }
	return bits
}

fn resolved_type(file &[]u8, sections &map[string]Span, unit &Unit, index int, depth int, mut refs DwarfReferences) TypeText {
	if depth > 8 || index < 0 || index >= unit.dies.len { return TypeText{ text: '?' } }
	die := unit.dies[index]
	name := string_attr(file, sections, unit, index, 0x03) or { '' }
	inner := unit.attr(index, 0x49)
	match die.tag {
		0x24 {
			encoding := unit.attr(index, 0x3e) or { Attr{} }
			size := unit.attr(index, 0x0b) or { Attr{} }
			class := if encoding.value == 4 && size.value <= 8 {
				libid.ParamClass.floating
			} else if encoding.value in [u64(3), u64(4)] {
				libid.ParamClass.other
			} else if size.value <= 8 {
				libid.ParamClass.integer
			} else {
				libid.ParamClass.other
			}
			return TypeText{ text: if name.len > 0 { name.clone() } else { '?' }, class: class, scalar: dwarf_scalar(encoding.value, size.value) }
		}
		0x0f, 0x1f, 0x10, 0x42, 0x26, 0x35, 0x37, 0x47, 0x01 {
			pointee := if target := inner {
				referenced_type(file, sections, unit, target, depth + 1, mut refs)
			} else {
				TypeText{ text: 'void' }
			}
			if die.tag == 0x01 {
				if width := dwarf_vector_width(unit, index, &pointee.scalar) {
					return TypeText{
						text:   '${pointee.text} vector[${width / pointee.scalar.bits}]'
						scalar: libid.DebugType{ kind: .vector, bits: width }
					}
				}
			}
			if pointee.text.len > 200 { return TypeText{ text: '?' } }
			suffix := match die.tag {
				0x0f, 0x1f { '*' }
				0x10 { '&' }
				0x42 { '&&' }
				0x26 { ' const' }
				0x35 { ' volatile' }
				0x37 { ' restrict' }
				0x47 { ' _Atomic' }
				else { '[]' }
			}
			class := if die.tag in [u64(0x0f), u64(0x1f), u64(0x10), u64(0x42)] {
				libid.ParamClass.integer
			} else if die.tag == 0x01 {
				libid.ParamClass.other
			} else {
				pointee.class
			}
			has_target := unit.attr(index, 0x49) != none
			size := unit.attr(index, 0x0b) or { Attr{ value: u64(unit.address_size) } }
			qualifies_record := die.tag in [u64(0x26), 0x35] && pointee.record.len > 0
			return TypeText{
				text:    '${pointee.text}${suffix}'
				class:   class
				scalar:  dwarf_indirect(die.tag, &pointee, !has_target, size.value)
				pointee: if qualifies_record {
					pointee.pointee + suffix
				} else {
					''
				}
				record:  if qualifies_record { pointee.record.clone() } else { '' }
			}
		}
		0x16 {
			pointee := if target := inner {
				referenced_type(file, sections, unit, target, depth + 1, mut refs)
			} else {
				TypeText{}
			}
			return TypeText{ text: if name.len > 0 { name.clone() } else { '?' }, class: pointee.class, scalar: pointee.scalar.clone(), pointee: pointee.pointee.clone(), record: pointee.record.clone() }
		}
		0x13, 0x02, 0x17, 0x04 {
			prefix := if die.tag == 0x17 {
				'union'
			} else if die.tag == 0x04 {
				'enum'
			} else {
				'struct'
			}
			record := if prefix == 'enum' { '' } else { dwarf_tag(&name, &prefix) }
			return TypeText{
				text:    '${prefix} ${if name.len > 0 {
					name.clone()
				} else {
					'{anonymous}'
				}}'
				class:   if die.tag == 0x04 {
					libid.ParamClass.integer
				} else {
					libid.ParamClass.other
				}
				pointee: record.clone()
				record:  record
			}
		}
		0x15 { return TypeText{ text: 'fn' } }
		0x3b {
			return TypeText{ text: if name.len > 0 { name.clone() } else { '?' }, class: .integer }
		}
		else { return TypeText{ text: '?' } }
	}
}

fn debug_function(file &[]u8, sections &map[string]Span, unit &Unit, index int, mut refs DwarfReferences) ?libid.DebugName {
	address := entry_address(file, sections, unit, index)?
	name := resolved_name(file, sections, unit, index, 0, mut refs)?
	ret := entry_type(file, sections, unit, index, 0, mut refs) or { TypeText{ text: 'void' } }
	range := debug_scope(file, sections, unit, index)
	size := if range.end > address { range.end - address } else { u64(0) }
	convention := unit.attr(index, 0x36) or { Attr{ value: 1 } }
	return libid.DebugName{ address: address, size: size, name: name.clone(), params_known: true, return_type: ret.text.clone(), result_type: ret.scalar.clone(), result_record: ret.record.clone(), normal_calling_convention: convention.value == 1 }
}

fn debug_scope(file &[]u8, sections &map[string]Span, unit &Unit, index int) PcRange {
	low := unit.attr(index, 0x11) or { return PcRange{} }
	start := attr_address(file, sections, unit, low) or { return PcRange{} }
	high := unit.attr(index, 0x12) or { return PcRange{} }
	end := if high.kind in [.number, .signed] && i64(high.value) >= 0 {
		checked_add(start, high.value) or { return PcRange{} }
	} else {
		attr_address(file, sections, unit, high) or { return PcRange{} }
	}
	return if end > start { PcRange{start, end} } else { PcRange{} }
}

fn debug_variable(file &[]u8, sections &map[string]Span, unit &Unit, index int) ?libid.DebugData {
	address := fixed_address(file, sections, unit, index)?
	name := name_of(file, sections, unit, index, 0)?
	return libid.DebugData{ address: address, name: name.clone() }
}

fn debug_location_scope(file &[]u8, sections &map[string]Span, unit &Unit, index int) PcRange {
	if ranges := unit.attr(index, 0x55) {
		return first_pc_range(file, sections, unit, ranges) or { PcRange{} }
	}
	return debug_scope(file, sections, unit, index)
}

fn collect_unit(file &[]u8, sections &map[string]Span, unit &Unit, mut refs DwarfReferences, mut info Info) {
	// Per-entry enclosing function state makes namespace/class nesting inexpensive.
	mut enclosing := []int{len: unit.dies.len, init: -1}
	mut scopes := []PcRange{len: unit.dies.len}
	mut emitted := map[int]int{}
	mut bases := map[int]libid.DebugPiece{}
	for index, die in unit.dies {
		outer := if die.parent >= 0 { enclosing[die.parent] } else { -1 }
		enclosing[index] = outer
		if die.parent >= 0 { scopes[index] = scopes[die.parent] }
		match die.tag {
			0x13 {
				collect_record(file, sections, unit, index, mut refs, mut info)
			}
			0x2e {
				enclosing[index] = index
				if outer >= 0 { continue }
				if function := debug_function(file, sections, unit, index, mut refs) {
					emitted[index] = info.functions.len
					info.functions << function.clone()
					scopes[index] = debug_location_scope(file, sections, unit, index)
					bases[index] = function_frame_base(file, sections, unit, index)
				}
			}
			0x0b, 0x1d, 0x25, 0x32 {
				scopes[index] = debug_location_scope(file, sections, unit, index)
			}
			0x05 {
				findex := emitted[die.parent] or { continue }
				name := resolved_name(file, sections, unit, index, 0, mut refs) or { '' }
				typ := entry_type(file, sections, unit, index, 0, mut refs) or { TypeText{} }
				locations := dwarf_locations(file, sections, unit, index, scopes[index], bases[outer])
				info.functions[findex].params << libid.DebugParam{ name: name.clone(), typ: typ.text.clone(), class: typ.class, scalar: typ.scalar.clone(), record: typ.record.clone(), locations: locations }
			}
			0x18 {
				findex := emitted[die.parent] or { continue }
				info.functions[findex].variadic = true
			}
			0x34 {
				if outer >= 0 {
					findex := emitted[outer] or { continue }
					name := resolved_name(file, sections, unit, index, 0, mut refs) or { continue }
					typ := entry_type(file, sections, unit, index, 0, mut refs) or { TypeText{} }
					locations := dwarf_locations(file, sections, unit, index, scopes[index], bases[outer])
					info.functions[findex].locals << libid.DebugLocal{ name: name.clone(), typ: typ.text.clone(), scalar: typ.scalar.clone(), locations: locations }
				} else if variable := debug_variable(file, sections, unit, index) {
					info.data << variable.clone()
				}
			}
			else {}
		}
	}
}

pub fn read_dwarf(file &[]u8) !Info {
	path := ''
	return read_elf_dwarf(file, &path)
}

fn read_elf_dwarf(file &[]u8, path &string) !Info {
	sections := elf_sections(file)!
	for section in sections {
		if section.name.starts_with('.zdebug_') || (section.name.starts_with('.debug_') && section.flags & 0x800 != 0) {
			unpacked, spans := unpack_debug_sections(file, &sections)!
			return read_linked_debug(&unpacked, &spans, path)
		}
	}
	spans := section_map(&sections)
	return read_linked_debug(file, &spans, path)
}

fn unpack_debug_sections(file &[]u8, sections &[]Section) !([]u8, map[string]Span) {
	mut unpacked := []u8{}
	mut spans := map[string]Span{}
	for section in sections {
		legacy := section.name.starts_with('.zdebug_')
		if !legacy && !section.name.starts_with('.debug_') { continue }
		name := if legacy { '.' + section.name[2..] } else { section.name.clone() }
		if name in spans { continue }
		start := unpacked.len
		if legacy || section.flags & 0x800 != 0 {
			append_debug_section(file, section, legacy, mut unpacked)!
		} else {
			if section.span.end - section.span.start > max_unpacked_debug_size - start {
				return error('DWARF sections exceed the decompression limit')
			}
			unpacked << file[section.span.start..section.span.end]
		}
		spans[name] = Span{start, unpacked.len}
	}
	return unpacked, spans
}

fn read_debug_sections(file &[]u8, spans &map[string]Span) !Info {
	path := ''
	return read_linked_debug(file, spans, &path)
}

fn read_linked_debug(file &[]u8, spans &map[string]Span, path &string) !Info {
	span := spans['.debug_info'] or { return error('no .debug_info section') }
	if span.start >= span.end { return error('no .debug_info section') }
	mut info := Info{ source: .dwarf }
	read_units(file, spans, span, path, mut info)
	info.finish()
	return info
}

fn read_units(file &[]u8, sections &map[string]Span, span Span, path &string, mut info Info) {
	mut refs := index_dwarf_references(file, sections, span, false, mut info)
	mut failures := 0
	for header in refs.headers {
		skeleton := header.unit_type == 4 && path.len > 0
		if !skeleton && header.unit_type !in [u64(1), u64(3)] { continue }
		mut unit := header.clone()
		parse_unit(file, sections, mut unit) or {
			failures++
			continue
		}
		if skeleton {
			recover_split_unit(file, sections, &unit, path, mut refs, mut info)
		} else {
			collect_unit(file, sections, &unit, mut refs, mut info)
		}
	}
	collect_type_units(file, sections, mut refs, mut info)
	if failures > 0 { info.notes << '${failures} DWARF units could not be read to their end' }
}

fn collect_type_units(file &[]u8, sections &map[string]Span, mut refs DwarfReferences, mut info Info) {
	mut failures := 0
	for header in refs.type_units {
		mut unit := header.clone()
		parse_unit(file, sections, mut unit) or {
			failures++
			continue
		}
		if index := unit.by_offset[unit.type_offset] {
			if unit.dies[index].tag == 0x13 {
				collect_record(file, sections, &unit, index, mut refs, mut info)
			}
		}
	}
	if failures > 0 { info.notes << '${failures} DWARF units could not be read to their end' }
}
