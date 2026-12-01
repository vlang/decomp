// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-project/lib.rs::bind_types and ctype/layout.rs::add_field.
module project

pub fn reserved_member(name &string) bool {
	if name.starts_with('_pad') || name.starts_with('_at_0x') || *name == 'vt' { return true }
	if !name.starts_with('f0x') { return false }
	parts := name[3..].split('_')
	if parts.len != 2 || parts[0].len == 0 { return false }
	for byte in parts[0].bytes() { if !byte.is_hex_digit() { return false } }
	bits := parts[1].trim_left('f')
	if bits.len == 0 { return false }
	for byte in bits.bytes() { if !byte.is_digit() { return false } }
	return true
}

fn field_record(mut types TypeLibrary, name &string) !int {
	if ctype_reserved(name) { return error('record name ${*name} is reserved by the decompiler') }
	if *name in types.names {
		base := types.strip(types.names[*name])
		if base < 0 || types.types[base].kind != .record {
			return error('${*name} is not a structure')
		}
		id := types.types[base].record
		if types.records[id].is_union {
			return error('${*name} is a union; field annotations describe structures')
		}
		if !types.records[id].defined { types.records[id].from_fields = true }
		return id
	}
	id := types.records.len
	types.records << CRecord{ name: name.clone(), from_fields: true, packed: true }
	typ := types.add_type(CType{ kind: .record, record: id })
	types.names[name.clone()] = typ
	return id
}

fn field_contains_record(types &TypeLibrary, typ int, record int, depth int) bool {
	if depth > 64 { return true }
	base := types.strip(typ)
	if base < 0 { return true }
	match types.types[base].kind {
		.array { return field_contains_record(types, types.types[base].target, record, depth + 1) }
		.record {
			id := types.types[base].record
			if id == record { return true }
			if id < 0 || id >= types.records.len { return true }
			for field in types.records[id].fields {
				if field_contains_record(types, field.type_id, record, depth + 1) { return true }
			}
		}
		else {}
	}
	return false
}

fn add_asserted_field(mut types TypeLibrary, record int, offset u64, name &string, typ int, comment &string, line int) ! {
	size, _ := types.size_align(typ)!
	if offset > 0xffffffff || size > 0xffffffff - offset {
		return error('field extends beyond 4 GiB')
	}
	end := offset + size
	if declared := types.records[record].declared_size {
		if end > declared {
			return error('field ends at 0x${end:x}, beyond @size(0x${declared:x})')
		}
	}
	if field_contains_record(&types, typ, record, 0) {
		return error('structure contains itself by value')
	}
	mut replaced := -1
	for i, field in types.records[record].fields {
		stop := field.offset + field.size
		if stop <= offset || end <= field.offset { continue }
		if field.offset == offset && stop == end && replaced < 0 {
			replaced = i
			continue
		}
		return error('field overlaps ${field.name} (0x${field.offset:x}..0x${stop:x})')
	}
	for i, field in types.records[record].fields {
		if field.name == *name && i != replaced {
			return error('structure already has member ${*name}')
		}
	}
	member := CField{ name: name.clone(), type_id: typ, offset: offset, size: size, explicit_offset: offset, comment: comment.clone(), origin_line: line }
	if replaced >= 0 {
		types.records[record].fields[replaced] = member
	} else {
		types.records[record].fields << member
	}
	types.records[record].fields.sort(a.offset < b.offset)
	if !types.records[record].defined {
		types.records[record].alignment = 1
	} else if types.records[record].declared_size == none && end > types.records[record].size {
		types.records[record].size = end
	}
}

// bind_fields returns an independent library with effective field assertions
// applied. Existing header offsets are fixed; a same-offset, same-width field
// replaces its header declaration, while every other overlap is rejected.
pub fn (p &Project) bind_fields(types &TypeLibrary) !TypeLibrary {
	mut bound := types.clone()
	for r in 0 .. bound.records.len {
		bound.records[r].layout_frozen = bound.records[r].size_known
		for f in 0 .. bound.records[r].fields.len {
			bound.records[r].fields[f].explicit_offset = bound.records[r].fields[f].offset
		}
	}
	state := p.effective()
	for subject in p.subjects() {
		if subject.kind != .field { continue }
		facts := state[subject.key()].clone()
		if facts.name.len == 0 || facts.typ.len == 0 { continue }
		line := facts.type_source.line
		if reserved_member(&facts.name) {
			return error('annotations.jsonl:${facts.name_source.line}: field name ${facts.name} is reserved')
		}
		parsed := parse_type(&facts.typ, &bound) or { return error('annotations.jsonl:${line}: field type: ${err.msg()}') }
		bound = parsed.types.clone()
		for r in 0 .. bound.records.len {
			if bound.records[r].size_known { bound.records[r].layout_frozen = true }
		}
		record := field_record(mut bound, &subject.record) or { return error('annotations.jsonl:${line}: ${err.msg()}') }
		add_asserted_field(mut bound, record, u64(subject.offset), &facts.name, parsed.type_id, &facts.comment, line) or {
			return error('annotations.jsonl:${line}: field ${subject.record}+0x${subject.offset:x}: ${err.msg()}')
		}
	}
	return bound
}

// bound_types parses declarations, applies field assertions, and checks the
// remaining effective signatures and scalar/object types against that library.
pub fn (p &Project) bound_types(windows bool) !TypeLibrary {
	return p.bound_types_for_target(legacy_type_abi(windows))
}

pub fn (p &Project) bound_types_for_target(abi TargetAbi) !TypeLibrary {
	base := parse_types_for_target(&p.types, abi)!
	bound := p.bind_fields(&base)!
	p.validate_bound_types(&bound)!
	return bound
}
