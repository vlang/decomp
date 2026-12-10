// CodeView TPI/IPI procedure types and module scope records.
module libid

struct PdbTypes {
	data []u8
mut:
	first   u32
	offsets []int
}

fn read_pdb_types(data []u8) PdbTypes {
	mut out := PdbTypes{ data: data }
	read_type_offsets(mut out)
	return out
}

fn read_type_offsets(mut types PdbTypes) {
	if types.data.len < 20 { return }
	header := raw_u32(&types.data, 4) or { return }
	first := raw_u32(&types.data, 8) or { return }
	end := raw_u32(&types.data, 12) or { return }
	size := raw_u32(&types.data, 16) or { return }
	if header < 20 || u64(header) > u64(types.data.len) || u64(size) > u64(types.data.len) - u64(header) || end < first {
		return
	}
	types.first = first
	mut pos := int(header)
	limit := int(header + size)
	for pos <= limit && limit - pos >= 4 && u64(types.offsets.len) < u64(end - first) {
		len := int(types.data[pos]) | (int(types.data[pos + 1]) << 8)
		if len < 2 || len > limit - pos - 2 { break }
		types.offsets << pos
		pos += len + 2
	}
}

fn (t &PdbTypes) record(index u32) ?PdbRecord {
	if index < t.first || u64(index - t.first) >= u64(t.offsets.len) { return none }
	at := t.offsets[int(index - t.first)]
	len := int(t.data[at]) | (int(t.data[at + 1]) << 8)
	kind := u16(t.data[at + 2]) | (u16(t.data[at + 3]) << 8)
	return PdbRecord{ kind: kind, start: at + 4, end: at + 2 + len }
}

struct PdbTypeName {
	text   string
	class  ParamClass
	scalar DebugType
	record string
}

fn simple_type(index u32) PdbTypeName {
	name := match index & 0xff {
		0x03 { 'void' }
		0x08 { 'HRESULT' }
		0x10 { 'signed char' }
		0x20 { 'unsigned char' }
		0x68 { 'int8_t' }
		0x69 { 'uint8_t' }
		0x70 { 'char' }
		0x71 { 'wchar_t' }
		0x7a { 'char16_t' }
		0x7b { 'char32_t' }
		0x7c { 'char8_t' }
		0x11 { 'short' }
		0x21 { 'unsigned short' }
		0x72 { 'int16_t' }
		0x73 { 'uint16_t' }
		0x12 { 'long' }
		0x22 { 'unsigned long' }
		0x74 { 'int' }
		0x75 { 'unsigned int' }
		0x13 { 'long long' }
		0x23 { 'unsigned long long' }
		0x76 { 'int64_t' }
		0x77 { 'uint64_t' }
		0x14 { '__int128' }
		0x24 { 'unsigned __int128' }
		0x30 { 'bool' }
		0x40 { 'float' }
		0x41 { 'double' }
		0x42 { 'long double' }
		else { '?' }
	}
	kind := index & 0xff
	mode := (index >> 8) & 15
	scalar := match kind {
		0x30 { DebugType{ kind: .boolean, bits: 8, spelling: 'bool' } }
		0x40 { DebugType{ kind: .floating, bits: 32, spelling: 'float' } }
		0x41 { DebugType{ kind: .floating, bits: 64, spelling: 'double' } }
		0x10, 0x68, 0x70 { pdb_integer(8, true) }
		0x20, 0x69, 0x7c { pdb_integer(8, false) }
		0x11, 0x72 { pdb_integer(16, true) }
		0x21, 0x71, 0x73, 0x7a { pdb_integer(16, false) }
		0x08, 0x12, 0x74 { pdb_integer(32, true) }
		0x22, 0x75, 0x7b { pdb_integer(32, false) }
		0x13, 0x76 { pdb_integer(64, true) }
		0x23, 0x77 { pdb_integer(64, false) }
		else { DebugType{} }
	}
	if mode != 0 {
		return PdbTypeName{
			text:   name + '*'
			class:  .integer
			scalar: if mode == 6 { pdb_pointer(&scalar, '', kind == 3) } else { DebugType{} }
		}
	}
	class := match scalar.kind {
		.floating { ParamClass.floating }
		.integer, .boolean { ParamClass.integer }
		else { ParamClass.other }
	}
	return PdbTypeName{ text: name, class: class, scalar: scalar }
}

fn pdb_integer(bits int, signed bool) DebugType {
	prefix := if signed { 'int' } else { 'uint' }
	return DebugType{ kind: .integer, bits: bits, signed: signed, spelling: '${prefix}${bits}_t' }
}

fn pdb_pointer(pointee &DebugType, record string, is_void bool) DebugType {
	spelling := if is_void {
		'void'
	} else if record.len > 0 {
		record.clone()
	} else {
		pointee.spelling.clone()
	}
	if spelling.len == 0 { return DebugType{} }
	return DebugType{
		kind:     .pointer
		bits:     64
		spelling: spelling + ' *'
		forward:  if record.len > 0 {
			record.clone()
		} else {
			pointee.forward.clone()
		}
	}
}

fn type_name(types &PdbTypes, index u32, depth int) PdbTypeName {
	if depth > 8 { return PdbTypeName{ text: '?', class: .other } }
	if index < 0x1000 { return simple_type(index) }
	record := types.record(index) or { return PdbTypeName{ text: '?', class: .other } }
	mut r := PdbReader{ data: &types.data, pos: record.start, end: record.end }
	match record.kind {
		0x1001 {
			inner := u32(r.integer(4) or { return PdbTypeName{ text: '?', class: .other } })
			mods := r.integer(2) or { 0 }
			name := type_name(types, inner, depth + 1)
			qualifiers := if mods & 1 != 0 { ' const' } else { '' } + if mods & 2 != 0 {
				' volatile'
			} else {
				''
			}
			return PdbTypeName{
				text:   name.text + qualifiers
				class:  name.class
				scalar: if name.scalar.spelling.len > 0 {
					DebugType{ ...name.scalar, spelling: name.scalar.spelling + qualifiers }
				} else {
					DebugType{}
				}
				record: name.record.clone()
			}
		}
		0x1002 {
			inner := u32(r.integer(4) or { return PdbTypeName{ text: '?', class: .other } })
			attrs := r.integer(4) or { 0 }
			name := type_name(types, inner, depth + 1)
			mode := (attrs >> 5) & 7
			suffix := match mode {
				1 { '&' }
				4 { '&&' }
				else { '*' }
			}
			return PdbTypeName{
				text:   name.text + suffix
				class:  if mode in [u64(0), 1, 4] { ParamClass.integer } else { ParamClass.other }
				scalar: if attrs & 31 == 0x0c && mode in [u64(0), 1, 4] {
					pdb_pointer(&name.scalar, name.record.clone(), inner == 3)
				} else {
					DebugType{}
				}
			}
		}
		0x1504, 0x1505, 0x1519, 0x1506, 0x1507 {
			prefix := if record.kind == 0x1507 {
				'enum '
			} else if record.kind == 0x1506 {
				'union '
			} else {
				'struct '
			}
			mut size := u64(0)
			if record.kind == 0x1507 {
				r.skip(12) or { return PdbTypeName{ text: prefix + '?', class: .integer } }
			} else {
				r.skip(if record.kind == 0x1506 { 8 } else { 16 }) or { return PdbTypeName{ text: prefix + '?', class: .other } }
				size = r.numeric() or { return PdbTypeName{ text: prefix + '?', class: .other } }
			}
			name := r.text() or { '?' }
			vector := pdb_named_vector(&name, size)
			if vector.kind == .vector {
				return PdbTypeName{ text: name.clone(), class: .other, scalar: vector }
			}
			c_tag := record.kind != 0x1507 && name.len in 1 .. 129 && !name[0].is_digit()
				&& name.bytes().all(it.is_alnum() || it == `_`)
			return PdbTypeName{
				record: if c_tag { prefix + name } else { '' }
				text:   prefix + if name.len > 200 {
					name[..200].clone()
				} else {
					name.clone()
				}
				class:  if record.kind == 0x1507 { .integer } else { .other }
			}
		}
		0x151b { return pdb_vector_name(types, mut r, depth) }
		0x1503 {
			inner := u32(r.integer(4) or { return PdbTypeName{ text: '?', class: .other } })
			name := type_name(types, inner, depth + 1)
			return PdbTypeName{ text: name.text + '[]', class: .other }
		}
		0x1008, 0x1009 { return PdbTypeName{ text: 'fn', class: .other } }
		else { return PdbTypeName{ text: '?', class: .other } }
	}
}

fn pdb_named_vector(name &string, size u64) DebugType {
	width := match *name {
		'__m64' { 8 }
		'__m128', '__m128d', '__m128i' { 16 }
		'__m256', '__m256d', '__m256i' { 32 }
		'__m512', '__m512d', '__m512i' { 64 }
		else { 0 }
	}
	if width == 0 || u64(width) != size { return DebugType{} }
	return DebugType{ kind: .vector, bits: width * 8 }
}

fn pdb_vector_name(types &PdbTypes, mut r PdbReader, depth int) PdbTypeName {
	element := u32(r.integer(4) or { return PdbTypeName{ text: '?', class: .other } })
	count := r.integer(4) or { return PdbTypeName{ text: '?', class: .other } }
	size := r.numeric() or { return PdbTypeName{ text: '?', class: .other } }
	lane := type_name(types, element, depth + 1)
	if lane.scalar.kind !in [.integer, .floating] || lane.scalar.bits !in [8, 16, 32, 64]
		|| count == 0 || count > 64 || size !in [u64(8), 16, 32, 64]
		|| u64(lane.scalar.bits) * count != u64(size) * 8 {
		return PdbTypeName{ text: '?', class: .other }
	}
	vector := DebugType{ kind: .vector, bits: int(size * 8) }
	if spelling := r.text() {
		if spelling.len > 0 {
			return PdbTypeName{ text: spelling.clone(), class: .other, scalar: vector }
		}
	}
	return PdbTypeName{ text: '${lane.text} vector[${count}]', class: .other, scalar: vector }
}

struct PdbProcedure {
mut:
	return_type               string
	result_type               DebugType
	normal_calling_convention bool
	params                    []DebugParam
	variadic                  bool
}

fn procedure_type(types &PdbTypes, index u32) ?PdbProcedure {
	mut out := PdbProcedure{}
	procedure_type_into(types, index, mut out) or { return none }
	return out
}

fn procedure_type_into(types &PdbTypes, index u32, mut out PdbProcedure) ! {
	record := types.record(index) or { return error('missing procedure type') }
	mut r := PdbReader{ data: &types.data, pos: record.start, end: record.end }
	ret := u32(r.integer(4)!)
	if record.kind == 0x1008 {
		out.normal_calling_convention = r.integer(1)! == 0 // CV_CALL_NEAR_C, used by the native x64/ARM64 ABI.
		r.skip(3)!
	} else if record.kind == 0x1009 {
		r.skip(12)!
	} else {
		return error('not a procedure type')
	}
	arglist := u32(r.integer(4)!)
	return_type := type_name(types, ret, 0)
	out.return_type = return_type.text.clone()
	out.result_type = return_type.scalar.clone()
	arg_record := types.record(arglist) or { return error('missing procedure argument list') }
	if arg_record.kind != 0x1201 { return error('not an argument list') }
	mut ar := PdbReader{ data: &types.data, pos: arg_record.start, end: arg_record.end }
	count := ar.integer(4)!
	if count > u64(ar.end - ar.pos) / 4 { return error('truncated argument list') }
	for i in u64(0) .. count {
		index_ := u32(ar.integer(4)!)
		if index_ == 0 && i + 1 == count {
			out.variadic = true
			break
		}
		name := type_name(types, index_, 0)
		out.params << DebugParam{ typ: name.text.clone(), class: name.class, scalar: name.scalar.clone() }
	}
}

fn function_type(ipi &PdbTypes, item u32) ?u32 {
	record := ipi.record(item) or { return none }
	if record.kind !in [u16(0x1601), 0x1602] { return none }
	mut r := PdbReader{ data: &ipi.data, pos: record.start, end: record.end }
	r.skip(4) or { return none }
	return u32(r.integer(4) or { return none })
}

fn read_module_symbols(data &[]u8, end int, base u64, rvas &[]u64, tpi &PdbTypes, ipi &PdbTypes, mut procedures []DebugName, mut globals []DebugData) {
	mut depth := 0
	mut current := DebugName{}
	mut active := false
	mut params := []DebugParam{}
	mut pending_param := -1
	mut pending_local := -1
	for record in pdb_records(data, 4, end) {
		mut r := PdbReader{ data: data, pos: record.start, end: record.end }
		if record.kind !in [u16(0x1140), 0x1141, 0x1142, 0x1143, 0x1144, 0x1145, 0x1177] {
			pending_param = -1
			pending_local = -1
		}
		match record.kind {
			0x110f, 0x1110, 0x1146, 0x1147 {
				if depth == 0 {
					depth = 1
					r.skip(12) or { continue }
					size := r.integer(4) or { continue }
					r.skip(8) or { continue }
					mut ty := u32(r.integer(4) or { continue })
					offset := u32(r.integer(4) or { continue })
					segment := u16(r.integer(2) or { continue })
					_ = r.integer(1) or { continue }
					name := r.text() or { continue }
					va := section_va(base, rvas, segment, offset) or { continue }
					if record.kind in [u16(0x1146), 0x1147] { ty = function_type(ipi, ty) or { 0 } }
					current = DebugName{ address: va, size: size, name: name }
					if proc := procedure_type(tpi, ty) {
						current.params = proc.params.clone()
						current.return_type = proc.return_type.clone()
						current.result_type = proc.result_type.clone()
						current.normal_calling_convention = proc.normal_calling_convention
						current.variadic = proc.variadic
						current.params_known = true
					}
					params = []DebugParam{}
					active = true
				} else {
					depth++
				}
			}
			0x1103, 0x1102, 0x1132, 0x114d, 0x115d { depth++ }
			0x0006, 0x114f, 0x114e {
				if depth > 0 { depth-- }
				if depth == 0 && active {
					merge_parameters(mut current, &params)
					procedures << current.clone()
					active = false
				}
			}
			0x113e {
				if depth < 1 || !active { continue }
				ty := u32(r.integer(4) or { continue })
				flags := r.integer(2) or { continue }
				name := r.text() or { continue }
				typ := type_name(tpi, ty, 0)
				if flags & 1 != 0 {
					if depth != 1 { continue }
					pending_param = params.len
					params << DebugParam{ name: name.clone(), typ: typ.text.clone(), class: typ.class, scalar: typ.scalar.clone() }
				} else {
					pending_local = current.locals.len
					current.locals << DebugLocal{ name: name.clone(), typ: typ.text.clone(), scalar: typ.scalar.clone() }
				}
			}
			0x1141, 0x1142, 0x1144, 0x1145 {
				if pending_param < 0 && pending_local < 0 { continue }
				ranges := pdb_defrange(mut r, record.kind, base, rvas, current.address, current.size) or { continue }
				if pending_param >= 0 {
					params[pending_param].locations << ranges.clone()
				} else {
					current.locals[pending_local].locations << ranges.clone()
				}
			}
			0x110c, 0x110d {
				if depth != 0 { continue }
				_ = r.integer(4) or { continue }
				offset := u32(r.integer(4) or { continue })
				segment := u16(r.integer(2) or { continue })
				name := r.text() or { continue }
				va := section_va(base, rvas, segment, offset) or { continue }
				globals << DebugData{ address: va, name: name }
			}
			else {}
		}
	}
}

fn merge_parameters(mut function DebugName, locals &[]DebugParam) {
	if function.params_known && locals.len == function.params.len + 1 && (*locals)[0].name == 'this' {
		function.params.insert(0, (*locals)[0].clone())
	}
	if function.params_known && function.params.len == locals.len {
		for i in 0 .. locals.len {
			function.params[i].name = (*locals)[i].name.clone()
			function.params[i].locations = (*locals)[i].locations.clone()
		}
	} else if !function.params_known && locals.len > 0 {
		function.params = (*locals).clone()
		function.params_known = true
	}
}
