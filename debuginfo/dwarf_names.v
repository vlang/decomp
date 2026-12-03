// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
// Native translation of fd-names/dwarf.rs name, scope, and C type reconstruction.
module debuginfo

import libid
import image

fn string_attr(file &[]u8, sections &map[string]Span, unit &Unit, index int, name u64) ?string {
	a := unit.attr(index, name)?
	return attr_string(file, sections, unit, a)
}

fn name_of(file &[]u8, sections &map[string]Span, unit &Unit, index int, depth int) ?string {
	if depth > 4 { return none }
	for name in [u64(0x6e), u64(0x2007), u64(0x03)] {
		if text := string_attr(file, sections, unit, index, name) { return text.clone() }
	}
	for attr in [u64(0x47), u64(0x31)] {
		if referenced := unit.referenced(index, attr) {
			if text := name_of(file, sections, unit, referenced, depth + 1) { return text.clone() }
		}
	}
	return none
}

struct TypeText {
	text            string
	class           libid.ParamClass = .other
	scalar          libid.DebugType
	pointee         string
	record          string
	callable        libid.DebugFunctionType
	callable_target bool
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
	if encoding in [u64(5), 6, 7, 8] && size in [u64(1), 2, 4, 8] {
		signed := encoding in [u64(5), 6]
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
		if pointee.callable_target {
			return libid.DebugType{ kind: .pointer, bits: 64, spelling: 'void *' }
		}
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
	mut target := unit.referenced(index, 0x49) or { -1 }
	if target < 0 {
		for attr in [u64(0x31), u64(0x47)] {
			if referenced := unit.referenced(index, attr) {
				if typ := unit.referenced(referenced, 0x49) {
					target = typ
					break
				}
			}
		}
	}
	if target >= 0 { return type_name(file, sections, unit, target, 0) }
	return TypeText{
		text: if unit.attr(index, 0x49) != none {
			'?'
		} else if unit.dies[index].tag == 0x2e {
			'void'
		} else {
			''
		}
	}
}

fn type_name(file &[]u8, sections &map[string]Span, unit &Unit, index int, depth int) TypeText {
	if depth > 8 || index < 0 || index >= unit.dies.len { return TypeText{ text: '?' } }
	// A declaration can carry only DW_AT_signature. Its definition belongs to
	// a type unit and supplies the record name used by pointer reconstruction.
	if target := unit.referenced(index, 0x69) {
		return type_name(file, sections, unit, target, depth + 1)
	}
	die := unit.dies[index]
	name := string_attr(file, sections, unit, index, 0x03) or { '' }
	inner := unit.referenced(index, 0x49) or { -1 }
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
			pointee := if inner >= 0 {
				type_name(file, sections, unit, inner, depth + 1)
			} else {
				TypeText{ text: 'void' }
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
				text:            '${pointee.text}${suffix}'
				class:           class
				scalar:          dwarf_indirect(die.tag, &pointee, !has_target, size.value)
				pointee:         if qualifies_record {
					pointee.pointee + suffix
				} else {
					''
				}
				record:          if qualifies_record { pointee.record.clone() } else { '' }
				callable:        dwarf_callable_indirect(die.tag, &pointee, size.value)
				callable_target: die.tag in [u64(0x26), 0x35] && pointee.callable_target
			}
		}
		0x16 {
			pointee := if inner >= 0 {
				type_name(file, sections, unit, inner, depth + 1)
			} else {
				TypeText{}
			}
			return TypeText{ text: if name.len > 0 { name.clone() } else { '?' }, class: pointee.class, scalar: pointee.scalar.clone(), pointee: pointee.pointee.clone(), record: pointee.record.clone(), callable: pointee.callable.clone(), callable_target: pointee.callable_target }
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
		0x15 {
			return TypeText{ text: 'fn', callable: dwarf_callable(file, sections, unit, index, depth + 1), callable_target: true }
		}
		0x3b {
			return TypeText{ text: if name.len > 0 { name.clone() } else { '?' }, class: .integer }
		}
		else { return TypeText{ text: '?' } }
	}
}

fn debug_function(file &[]u8, sections &map[string]Span, unit &Unit, index int) ?libid.DebugName {
	address := entry_address(file, sections, unit, index)?
	name := name_of(file, sections, unit, index, 0)?
	ret := type_text(file, sections, unit, index)
	mut size := u64(0)
	if high := unit.attr(index, 0x12) {
		if high.kind == .address && high.value > address {
			size = high.value - address
		} else if high.kind in [.number, .signed] && i64(high.value) >= 0 {
			size = high.value
		}
	}
	convention := unit.attr(index, 0x36) or { Attr{ value: 1 } }
	return libid.DebugName{ address: address, size: size, name: name.clone(), params_known: true, return_type: ret.text.clone(), result_type: ret.scalar.clone(), normal_calling_convention: convention.value == 1, frame_base: debug_locations(file, sections, unit, index, 0x40) }
}

fn debug_parameter(file &[]u8, sections &map[string]Span, unit &Unit, index int) libid.DebugParam {
	name := name_of(file, sections, unit, index, 0) or { '' }
	typ := type_text(file, sections, unit, index)
	return libid.DebugParam{ name: name.clone(), typ: typ.text.clone(), class: typ.class, scalar: typ.scalar.clone(), callable: typ.callable.clone(), locations: debug_locations(file, sections, unit, index, 2) }
}

fn debug_variable(file &[]u8, sections &map[string]Span, unit &Unit, index int) ?libid.DebugData {
	address := fixed_address(file, sections, unit, index)?
	name := name_of(file, sections, unit, index, 0)?
	return libid.DebugData{ address: address, name: name.clone() }
}

fn collect_unit(file &[]u8, sections &map[string]Span, unit &Unit, mut info Info) {
	// Per-entry enclosing function state makes namespace/class nesting inexpensive.
	mut enclosing := []int{len: unit.dies.len, init: -1}
	mut emitted := map[int]int{}
	for index, die in unit.dies {
		outer := if die.parent >= 0 { enclosing[die.parent] } else { -1 }
		enclosing[index] = outer
		match die.tag {
			0x2e {
				enclosing[index] = index
				if outer >= 0 { continue }
				if function := debug_function(file, sections, unit, index) {
					emitted[index] = info.functions.len
					info.functions << function.clone()
				}
			}
			0x05 {
				findex := emitted[die.parent] or { continue }
				info.functions[findex].params << debug_parameter(file, sections, unit, index)
			}
			0x18 {
				findex := emitted[die.parent] or { continue }
				info.functions[findex].variadic = true
			}
			0x34 {
				if outer >= 0 {
					if findex := emitted[outer] {
						if variable := debug_local(file, sections, unit, index) {
							info.functions[findex].locals << variable.clone()
						}
					}
					continue
				}
				if variable := debug_variable(file, sections, unit, index) {
					info.data << variable.clone()
				}
			}
			else {}
		}
	}
}

// Normalize compressed/container sections, then resolve compile/type-unit references.
pub fn read_dwarf(file &[]u8) !Info {
	arch := if file.len >= 20 && ((file[0] == 0x7f && (uint_at(file, 18, 2, file.len) or { 0 }) == 183) || ((uint_at(file, 0, 4, file.len) or { 0 }) == 0xfeedfacf && (uint_at(file, 4, 4, file.len) or { 0 }) == 0x0100000c)) {
		image.Arch.aarch64
	} else {
		image.Arch.x86_64
	}
	input := dwarf_input(file, arch)!
	return read_dwarf_input(&input, &Unit{})
}
