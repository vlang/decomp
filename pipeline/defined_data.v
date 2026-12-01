// SPDX-License-Identifier: MIT
module pipeline

import dataindex
import encoding.utf8
import image
import math
import project

const defined_data_preview_bytes = 64
const defined_data_preview_fields = 16

pub struct DefinedDataQuery {
pub:
	query    string
	category string
	cursor   int
	limit    int = 100
}

pub struct DefinedDataRow implements IClone {
pub:
	address   string
	size      u64
	kind      string
	name      string
	type_name string @[json: 'type']
	alignment u64
}

pub struct DefinedDataPage {
pub:
	rows  []DefinedDataRow
	total int
}

pub struct DefinedDataComponent implements IClone {
pub:
	name      string
	offset    u64
	size      u64
	type_name string @[json: 'type']
	value     string
}

pub struct DefinedDataDetails {
pub:
	row                  DefinedDataRow
	section              string
	file_offset          string
	file_bytes           u64
	comment              string
	bytes                string
	preview_length       int
	components           []DefinedDataComponent
	components_truncated bool
	import_name          string
	import_library       string
	target               LocationMatch
	target_kind          string
}

struct DataUnitNames {
	objects map[u64]string
	imports map[u64]int
}

fn (s &Session) defined_units(origin u64, end u64) !map[u64]DataUnitFact {
	mut units := map[u64]DataUnitFact{}
	collect_loader_data(&s.img, origin, end, mut units)
	if s.has_project {
		subjects := s.project.subjects()
		collect_typed_data(&s.img, &subjects, &s.annotations, &s.types, origin, end, mut units)!
	}
	return units
}

fn (s &Session) data_unit_names(origin u64, end u64) DataUnitNames {
	mut objects := map[u64]string{}
	for symbol in s.img.symbols {
		if symbol.kind == .object && symbol.name != '' && symbol.address >= origin
			&& symbol.address - origin < end && symbol.address !in objects {
			objects[symbol.address] = symbol.name.clone()
		}
	}
	mut imports := map[u64]int{}
	for index, imported in s.img.imports {
		if imported.slot != 0 && imported.slot >= origin && imported.slot - origin < end
			&& imported.slot !in imports {
			imports[imported.slot] = index
		}
	}
	return DataUnitNames{ objects: objects, imports: imports }
}

fn defined_import_label(imported &image.Import) string {
	if imported.name != '' { return imported.name.clone() }
	return if imported.ordinal > 0 { 'Ordinal ${imported.ordinal}' } else { '' }
}

fn (s &Session) data_unit_row(fact &DataUnitFact, names &DataUnitNames) DefinedDataRow {
	address := '0x${fact.address:x}'
	facts := s.annotations['global:${address}'].clone()
	mut name := facts.name.clone()
	if name == '' {
		if index := names.imports[fact.address] {
			name = defined_import_label(&s.img.imports[index])
		}
	}
	if name == '' { name = names.objects[fact.address].clone() }
	if name == '' {
		name = s.debug.data_at(fact.address) or { 'data_${fact.address:x}' }
	}
	return DefinedDataRow{
		address:   address
		size:      fact.size
		kind:      fact.kind.clone()
		name:      name
		type_name: fact.typ.name.clone()
		alignment: fact.typ.alignment
	}
}

pub fn (s &Session) defined_data_page(query &DefinedDataQuery) !DefinedDataPage {
	if query.category !in ['', 'typed', 'objects', 'slots'] {
		return error('defined data category must be typed, objects, slots, or empty')
	}
	if query.limit < 1 || query.limit > 500 || query.cursor < 0 {
		return error('defined data requires a nonnegative cursor and a limit of 1 to 500')
	}
	units := s.defined_units(0, ~u64(0))!
	names := s.data_unit_names(0, ~u64(0))
	needle := utf8.to_lower(query.query.trim_space())
	mut addresses := units.keys()
	addresses.sort()
	mut rows := []DefinedDataRow{cap: query.limit}
	mut total := 0
	for address in addresses {
		fact := units[address].clone()
		category := match fact.kind {
			'project' { 'typed' }
			'object' { 'objects' }
			else { 'slots' }
		}
		if query.category != '' && query.category != category { continue }
		if needle != '' || (total >= query.cursor && rows.len < query.limit) {
			row := s.data_unit_row(&fact, &names)
			if needle != '' {
				fields := [row.name.clone(), row.address.clone(), row.type_name.clone(),
					fact.typ.underlying.clone(), row.kind.clone()]
				if !fields.any(utf8.to_lower(it).contains(needle)) { continue }
			}
			if total >= query.cursor && rows.len < query.limit { rows << row }
		}
		total++
	}
	return DefinedDataPage{ rows: rows, total: total }
}

fn (s &Session) defined_scalar(address u64, size u64, id int, lib &project.TypeLibrary) string {
	base := lib.strip(id)
	if base < 0 { return '' }
	typ := &lib.types[base]
	if typ.kind == .pointer {
		value := s.img.read_pointer(address) or { return '' }
		return '0x${value:x}'
	}
	if typ.kind !in [.boolean, .integer, .floating, .enumeration] { return '' }
	value := match size {
		1 { u64(s.img.read_u8(address) or { return '' }) }
		2 { u64(s.img.read_u16(address) or { return '' }) }
		4 { u64(s.img.read_u32(address) or { return '' }) }
		8 { s.img.read_u64(address) or { return '' } }
		else { return '' }
	}
	if typ.kind == .boolean { return (value != 0).str() }
	if typ.kind == .floating {
		return match size {
			4 { math.f32_from_bits(u32(value)).str() }
			8 { math.f64_from_bits(value).str() }
			else { '' }
		}
	}
	enum_type := typ.kind == .enumeration
	signed := if enum_type {
		underlying := lib.strip(lib.enums[typ.record].underlying)
		if underlying < 0 { return '' }
		lib.types[underlying].signed
	} else {
		typ.signed
	}
	shift := int(64 - size * 8)
	numeric := i64(value << shift) >> shift
	text := if signed { numeric.str() } else { value.str() }
	if enum_type {
		for item in lib.enums[typ.record].values {
			if (signed && item.value == numeric) || (!signed && u64(item.value) == value) {
				return '${item.name} (${text})'
			}
		}
	}
	return text
}

fn (s &Session) defined_component(fact &DataUnitFact, name string, offset u64, size u64, id int, lib &project.TypeLibrary) DefinedDataComponent {
	return DefinedDataComponent{
		name:      name
		offset:    offset
		size:      size
		type_name: lib.spell(id)
		value:     s.defined_scalar(fact.address + offset, size, id, lib)
	}
}

fn (s &Session) defined_components(fact &DataUnitFact, parsed &project.ParsedType) ([]DefinedDataComponent, bool) {
	lib := &parsed.types
	mut parts := []DefinedDataComponent{}
	base := lib.strip(parsed.type_id)
	if base < 0 { return parts, false }
	typ := &lib.types[base]
	match typ.kind {
		.record {
			record := &lib.records[typ.record]
			for field in record.fields {
				if field.size == 0 || field.offset >= fact.size || field.size > fact.size - field.offset {
					continue
				}
				if parts.len == defined_data_preview_fields { return parts, true }
				parts << s.defined_component(fact, field.name.clone(), field.offset, field.size, field.type_id, lib)
			}
		}
		.array {
			size, _ := lib.size_align(typ.target) or { return parts, false }
			count := math.min(typ.count, i64(defined_data_preview_fields))
			for i in i64(0) .. count {
				parts << s.defined_component(fact, '[${i}]', u64(i) * size, size, typ.target, lib)
			}
			return parts, typ.count > count
		}
		else {
			parts << s.defined_component(fact, 'Value', 0, fact.size, parsed.type_id, lib)
		}
	}
	return parts, false
}

fn (s &Session) defined_data_target(address u64, kind &string, typed_pointer bool) (?u64, string) {
	if *kind == 'ifunc-resolver' {
		for pointer in s.img.pointers {
			if pointer.slot == address && pointer.ifunc { return pointer.target, 'Resolver' }
		}
	}
	if *kind == 'pointer' || typed_pointer {
		return s.img.read_pointer(address), 'Pointer'
	}
	return none, ''
}

pub fn (s &Session) defined_data_details(address u64) !DefinedDataDetails {
	units := s.defined_units(address, 1)!
	fact := units[u64(0)] or { return error('No defined data starts at 0x${address:x}.') }
	names := s.data_unit_names(address, 1)
	row := s.data_unit_row(&fact, &names)
	mapping := s.img.mapping_at(address) or { return error('Address ${row.address} is unmapped.') }
	delta := address - mapping.va
	file_bytes := if delta < mapping.file_size {
		math.min(fact.size, mapping.file_size - delta)
	} else {
		u64(0)
	}
	file_offset := if offset := s.img.file_offset(address) { '0x${offset:x}' } else { '' }
	section := if found := dataindex.section_at(&s.img, address) { found.name.clone() } else { '' }
	length := int(math.min(fact.size, u64(defined_data_preview_bytes)))
	facts := s.annotations['global:${row.address}'].clone()
	mut import_name := ''
	mut import_library := ''
	if index := names.imports[address] {
		imported := &s.img.imports[index]
		import_name = defined_import_label(imported)
		import_library = imported.library.clone()
	}
	mut parts := []DefinedDataComponent{}
	mut truncated := false
	mut typed_pointer := false
	if fact.kind == 'project' {
		parsed := project.parse_type(&fact.typ.text, &s.types)!
		parts, truncated = s.defined_components(&fact, &parsed)
		base := parsed.types.strip(parsed.type_id)
		typed_pointer = base >= 0 && parsed.types.types[base].kind == .pointer
	}
	target_address, target_kind := s.defined_data_target(address, &fact.kind, typed_pointer)
	target := if va := target_address {
		empty := ''
		if va != 0 { s.location_at(va, &empty) or { LocationMatch{} } } else { LocationMatch{} }
	} else {
		LocationMatch{}
	}
	return DefinedDataDetails{
		row:                  row
		section:              section
		file_offset:          file_offset
		file_bytes:           file_bytes
		comment:              facts.comment.clone()
		bytes:                s.memory_dump(address, length)!
		preview_length:       length
		components:           parts
		components_truncated: truncated
		import_name:          import_name
		import_library:       import_library
		target:               target
		target_kind:          target_kind
	}
}
