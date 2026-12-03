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
	text            string
	class           ParamClass
	scalar          DebugType
	record          string
	callable        DebugFunctionType
	callable_target bool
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
	if (index >> 8) & 15 != 0 {
		return PdbTypeName{ text: name + '*', class: .integer, scalar: pdb_simple_pointer(index) }
	}
	class := if index & 0xff in [u32(0x40), 0x41] {
		ParamClass.floating
	} else if index & 0xff in [u32(0x03), 0x14, 0x24, 0x42] || name == '?' {
		ParamClass.other
	} else {
		ParamClass.integer
	}
	return PdbTypeName{ text: name, class: class, scalar: pdb_simple_scalar(index) }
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
			return PdbTypeName{
				text:            name.text + if mods & 1 != 0 { ' const' } else { '' } + if mods & 2 != 0 {
					' volatile'
				} else {
					''
				}
				class:           name.class
				scalar:          DebugType{
					...name.scalar
					spelling: name.scalar.spelling + if mods & 1 != 0 {
						' const'
					} else {
						''
					} + if mods & 2 != 0 { ' volatile' } else { '' }
				}
				record:          name.record.clone()
				callable:        name.callable.clone()
				callable_target: name.callable_target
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
			return PdbTypeName{ text: name.text + suffix, class: .integer, scalar: pdb_pointer_scalar(&name, attrs), callable: pdb_indirect_callable(&name, attrs) }
		}
		0x1504, 0x1505, 0x1519, 0x1506, 0x1507 {
			prefix := if record.kind == 0x1507 {
				'enum '
			} else if record.kind == 0x1506 {
				'union '
			} else {
				'struct '
			}
			mut underlying := u32(0)
			if record.kind == 0x1507 {
				r.skip(4) or { return PdbTypeName{ text: prefix + '?', class: .integer } }
				underlying = u32(r.integer(4) or { 0 })
				r.skip(4) or { return PdbTypeName{ text: prefix + '?', class: .integer } }
			} else {
				r.skip(if record.kind == 0x1506 { 8 } else { 16 }) or { return PdbTypeName{ text: prefix + '?', class: .other } }
				_ = r.numeric() or { return PdbTypeName{ text: prefix + '?', class: .other } }
			}
			name := r.text() or { '?' }
			return PdbTypeName{
				text:   prefix + if name.len > 200 {
					name[..200].clone()
				} else {
					name.clone()
				}
				class:  if record.kind == 0x1507 { .integer } else { .other }
				scalar: if record.kind == 0x1507 {
					type_name(types, underlying, depth + 1).scalar.clone()
				} else {
					DebugType{}
				}
				record: pdb_record_spelling(record.kind, &prefix, &name)
			}
		}
		0x1503 {
			inner := u32(r.integer(4) or { return PdbTypeName{ text: '?', class: .other } })
			name := type_name(types, inner, depth + 1)
			return PdbTypeName{ text: name.text + '[]', class: .other }
		}
		0x1008 {
			return PdbTypeName{ text: 'fn', class: .other, callable: pdb_callable(types, index, depth + 1), callable_target: true }
		}
		0x1009 { return PdbTypeName{ text: 'fn', class: .other } }
		else { return PdbTypeName{ text: '?', class: .other } }
	}
}

struct PdbProcedure {
mut:
	return_type               string
	result_type               DebugType
	normal_calling_convention bool
	calling_convention        u8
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
	if record.kind == 0x1009 {
		r.skip(8)!
	} else if record.kind != 0x1008 {
		return error('not a procedure type')
	}
	convention := r.integer(1)!
	r.skip(3)!
	out.normal_calling_convention = convention == 0
	out.calling_convention = u8(convention)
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
		out.params << DebugParam{ typ: name.text.clone(), class: name.class, scalar: name.scalar.clone(), callable: name.callable.clone() }
	}
}

fn function_type(ipi &PdbTypes, item u32) ?u32 {
	record := ipi.record(item) or { return none }
	if record.kind !in [u16(0x1601), 0x1602] { return none }
	mut r := PdbReader{ data: &ipi.data, pos: record.start, end: record.end }
	r.skip(4) or { return none }
	return u32(r.integer(4) or { return none })
}

fn read_module_symbols(data &[]u8, end int, base u64, rvas &[]u64, tpi &PdbTypes, ipi &PdbTypes, machine u16, mut procedures []DebugName, mut globals []DebugData) {
	mut depth := 0
	mut current := DebugName{}
	mut active := false
	mut locals := []DebugParam{}
	mut last_local := -1
	mut last_parameter := false
	mut local_frame := ''
	mut parameter_frame := ''
	for record in pdb_records(data, 4, end) {
		mut r := PdbReader{ data: data, pos: record.start, end: record.end }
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
						current.normal_calling_convention = proc.normal_calling_convention || (machine == 0xaa64 && proc.calling_convention == 0x11)
						current.variadic = proc.variadic
						current.params_known = true
					}
					locals = []DebugParam{}
					last_local = -1
					local_frame = ''
					parameter_frame = ''
					active = true
				} else {
					depth++
				}
			}
			0x1103, 0x1102, 0x1132, 0x114d, 0x115d {
				depth++
				last_local = -1
			}
			0x0006, 0x114f, 0x114e {
				last_local = -1
				if depth > 0 { depth-- }
				if depth == 0 && active {
					merge_parameters(mut current, &locals)
					procedures << current.clone()
					active = false
				}
			}
			0x1012 {
				if !active { continue }
				r.skip(22) or { continue }
				flags := r.integer(4) or { continue }
				local_frame = pdb_frame_register(machine, (flags >> 14) & 3)
				parameter_frame = pdb_frame_register(machine, (flags >> 16) & 3)
			}
			0x113e {
				last_local = -1
				if depth == 0 || !active { continue }
				ty := u32(r.integer(4) or { continue })
				flags := r.integer(2) or { continue }
				name := r.text() or { continue }
				typ := type_name(tpi, ty, 0)
				if flags & 1 != 0 {
					if depth != 1 { continue }
					last_local = locals.len
					last_parameter = true
					locals << DebugParam{ name: name, typ: typ.text.clone(), class: typ.class, scalar: typ.scalar.clone(), callable: typ.callable.clone() }
				} else {
					last_local = current.locals.len
					last_parameter = false
					current.locals << DebugVariable{ name: name, typ: typ.text.clone(), scalar: typ.scalar.clone() }
				}
			}
			0x113f, 0x1140, 0x1141, 0x1142, 0x1143, 0x1144, 0x1145 {
				if last_local < 0 || !active { continue }
				frame := if last_parameter { parameter_frame.clone() } else { local_frame.clone() }
				locations := pdb_location(data, record, machine, &frame, base, rvas, &current)
				if last_parameter {
					locals[last_local].locations << locations.clone()
				} else {
					current.locals[last_local].locations << locations.clone()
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
