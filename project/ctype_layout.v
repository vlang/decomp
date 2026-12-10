module project

struct CSpan {
	start u64
	end   u64
}

struct CFieldOrder {
	index  int
	offset u64
}

fn ctype_align(value u64, alignment u64) !u64 {
	if alignment == 0 || alignment & (alignment - 1) != 0 { return error('invalid type alignment') }
	if value > 0xffffffff || alignment - 1 > 0xffffffff - value {
		return error('type layout exceeds 4 GiB')
	}
	return (value + alignment - 1) & ~(alignment - 1)
}

fn ctype_layout_all(mut lib TypeLibrary) ! {
	mut states := []u8{len: lib.records.len}
	for i in 0 .. lib.records.len { ctype_layout_record(mut lib, i, mut states, 0)! }
}

fn ctype_size_now(mut lib TypeLibrary, id int) !u64 {
	mut states := []u8{len: lib.records.len}
	ctype_ensure_type(mut lib, id, mut states, 0)!
	size, _ := lib.size_align(id)!
	return size
}

fn ctype_ensure_type(mut lib TypeLibrary, id int, mut states []u8, depth int) ! {
	if depth > 64 || id < 0 || id >= lib.types.len {
		return error('cyclic or excessively nested type')
	}
	kind := lib.types[id].kind
	if kind == .record {
		ctype_layout_record(mut lib, lib.types[id].record, mut states, depth + 1)!
	}
	if kind in [.array, .alias] {
		ctype_ensure_type(mut lib, lib.types[id].target, mut states, depth + 1)!
	}
}

fn ctype_layout_record(mut lib TypeLibrary, id int, mut states []u8, depth int) ! {
	if depth > 64 || id < 0 || id >= lib.records.len { return error('invalid record type') }
	if states[id] == 2 { return }
	if lib.records[id].layout_frozen {
		states[id] = 2
		return
	}
	if states[id] == 1 {
		return error('record ${lib.records[id].name} contains itself by value; use a pointer')
	}
	states[id] = 1
	if !lib.records[id].defined {
		states[id] = 2
		return
	}
	mut cursor := u64(0)
	mut end := u64(0)
	mut max_alignment := u64(1)
	mut spans := []CSpan{}
	packed := lib.records[id].packed
	is_union := lib.records[id].is_union
	field_count := lib.records[id].fields.len
	for i in 0 .. field_count {
		type_id := lib.records[id].fields[i].type_id
		ctype_ensure_type(mut lib, type_id, mut states, depth + 1)!
		base := lib.strip(type_id)
		flexible := i + 1 == field_count && !is_union && base >= 0 && lib.types[base].kind == .array && lib.types[base].count < 0
		mut size := u64(0)
		mut alignment := u64(1)
		if flexible {
			_, element_alignment := lib.size_align(lib.types[base].target)!
			alignment = element_alignment
		} else {
			field_size, field_alignment := lib.size_align(type_id) or { return error('record ${lib.records[id].name}, member ${lib.records[id].fields[i].name}: ${err.msg()}') }
			size = field_size
			alignment = field_alignment
		}
		if packed { alignment = 1 }
		if alignment > max_alignment { max_alignment = alignment }
		offset := if explicit := lib.records[id].fields[i].explicit_offset {
			explicit
		} else if is_union {
			u64(0)
		} else {
			ctype_align(cursor, alignment)!
		}
		if offset > 0xffffffff || size > 0xffffffff - offset {
			return error('record exceeds 4 GiB')
		}
		stop := offset + size
		lib.records[id].fields[i].offset = offset
		lib.records[id].fields[i].size = size
		if stop > end { end = stop }
		if !is_union {
			cursor = stop
			if size > 0 { spans << CSpan{ start: offset, end: stop } }
		}
	}
	spans.sort(a.start < b.start)
	for i in 1 .. spans.len {
		if spans[i].start < spans[i - 1].end {
			return error('overlapping members in struct ${lib.records[id].name}; use a union')
		}
	}
	if lib.records[id].declared_alignment > max_alignment {
		max_alignment = lib.records[id].declared_alignment
	}
	mut size := ctype_align(end, max_alignment)!
	if declared := lib.records[id].declared_size {
		if declared < end { return error('members of ${lib.records[id].name} exceed @size') }
		size = declared
	}
	lib.records[id].size = size
	lib.records[id].alignment = max_alignment
	lib.records[id].size_known = true
	states[id] = 2
}

pub fn (lib &TypeLibrary) leaves(record_id int) []TypeLeaf {
	mut leaves := []TypeLeaf{}
	if record_id < 0 || record_id >= lib.records.len { return leaves }
	for field in lib.records[record_id].fields {
		lib.collect_leaves(field.type_id, field.offset, field.name.clone(), 0, mut leaves)
	}
	return leaves
}

fn (lib &TypeLibrary) collect_leaves(id int, offset u64, path string, depth int, mut leaves []TypeLeaf) {
	if depth > 32 || leaves.len >= 65536 { return }
	base := lib.strip(id)
	if base < 0 { return }
	typ := &lib.types[base]
	if typ.kind == .record {
		if typ.record < 0 || typ.record >= lib.records.len { return }
		for field in lib.records[typ.record].fields {
			member := if path.len == 0 {
				field.name.clone()
			} else if field.name.len == 0 {
				path.clone()
			} else {
				path + '.' + field.name
			}
			lib.collect_leaves(field.type_id, offset + field.offset, member, depth + 1, mut leaves)
		}
	} else if typ.kind == .array {
		if typ.count < 0 || typ.count > 256 { return }
		size, _ := lib.size_align(typ.target) or { return }
		for i in i64(0) .. typ.count {
			lib.collect_leaves(typ.target, offset + u64(i) * size, '${path}[${i}]', depth + 1, mut leaves)
		}
	} else if typ.kind in [.integer, .floating, .boolean, .pointer, .enumeration, .vector] {
		size, _ := lib.size_align(id) or { return }
		leaves << TypeLeaf{ offset: offset, bits: int(size * 8), path: path, type_id: id, kind: typ.kind }
	}
}

// render_record makes explicit gaps and stores scalar lanes at their machine
// widths, independent of the host C ABI (e.g. Windows long on a Linux host).
pub fn (lib &TypeLibrary) render_record(id int) !string {
	if id < 0 || id >= lib.records.len { return error('unknown record') }
	record := &lib.records[id]
	kind := if record.is_union { 'union' } else { 'struct' }
	name := if record.name.len == 0 { 'decomp_anon_${id}' } else { ctype_ident(&record.name) }
	if !record.defined && !record.from_fields { return '${kind} ${name};\n' }
	if record.from_fields && !record.size_known {
		body := lib.record_body(id, 0)!
		return '${kind} ${name} { /* asserted fields; total size unknown */\n${body}} __attribute__((packed));\n'
	}
	if !record.size_known { return error('record size is unknown') }
	body := lib.record_body(id, 0)!
	return '${kind} ${name} { /* asserted project layout */\n${body}} __attribute__((packed));\n_Static_assert(sizeof(${kind} ${name}) == ${record.size}, "project layout");\n'
}

fn (lib &TypeLibrary) storage_declaration(id int, name string, depth int) !string {
	if depth > 32 { return error('record rendering exceeds nesting limit') }
	base := lib.strip(id)
	if base < 0 { return error('invalid storage type') }
	typ := &lib.types[base]
	match typ.kind {
		.integer, .boolean {
			bits := if typ.kind == .boolean { 8 } else { typ.bits }
			type_name := if bits == 128 { '__uint128_t' } else { 'uint${bits}_t' }
			return type_name + ' ' + name
		}
		.floating {
			type_name := match typ.bits {
				32 { 'float' }
				64 { 'double' }
				else { 'long double' }
			}
			return type_name + ' ' + name
		}
		.vector {
			return 'uint8_t ${name}[${typ.bits / 8}]'
		}
		.enumeration {
			return lib.storage_declaration(lib.enums[typ.record].underlying, name, depth + 1)
		}
		.array {
			count := if typ.count < 0 { '' } else { typ.count.str() }
			return lib.storage_declaration(typ.target, name + '[' + count + ']', depth + 1)
		}
		.record {
			record := &lib.records[typ.record]
			if record.name.len == 0 {
				kind := if record.is_union { 'union' } else { 'struct' }
				return kind + ' {\n' + lib.record_body(typ.record, depth + 1)! + '} __attribute__((packed))' + if name.len > 0 {
					' ' + name
				} else {
					''
				}
			}
			return lib.declaration(id, name)
		}
		else { return lib.declaration(id, name) }
	}
}

fn (lib &TypeLibrary) record_body(id int, depth int) !string {
	if depth > 32 { return error('record rendering exceeds nesting limit') }
	record := &lib.records[id]
	mut text := ''
	mut cursor := u64(0)
	mut order := []CFieldOrder{cap: record.fields.len}
	for i, field in record.fields { order << CFieldOrder{ index: i, offset: field.offset } }
	if !record.is_union { order.sort(a.offset < b.offset) }
	for item in order {
		i := item.index
		field := &record.fields[i]
		if field.comment.len > 0 {
			text += '    /* ' + field.comment.replace('*/', '* /').replace('\n', ' ') + ' */\n'
		}
		field_name := ctype_ident(&field.name)
		declaration := lib.storage_declaration(field.type_id, field_name, depth + 1)!
		if record.is_union {
			if field.offset == 0 {
				text += '    ' + declaration + ';\n'
			} else {
				text += '    struct { uint8_t _pad_${i}[${field.offset}]; ' + declaration + '; } __attribute__((packed));\n'
			}
		} else {
			if field.offset > cursor {
				text += '    uint8_t _pad_${cursor:x}[${field.offset - cursor}];\n'
			}
			text += '    ' + declaration + ';\n'
			cursor = field.offset + field.size
		}
	}
	if record.is_union {
		text += '    uint8_t _size[${record.size}];\n'
	} else if cursor < record.size {
		text += '    uint8_t _pad_${cursor:x}[${record.size - cursor}];\n'
	}
	return text
}
