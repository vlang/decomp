// SPDX-License-Identifier: MIT
module pipeline

import math
import project

struct ScalarDataWalk {
	lib       &project.TypeLibrary
	root_type int
	address   u64
	name      string
	data      &[]u8
	start     int
	end       int
mut:
	path []int
}

fn (walk &ScalarDataWalk) label(type_id int) string {
	mut id := walk.root_type
	mut name := walk.name.clone()
	for index in walk.path {
		typ := &walk.lib.types[walk.lib.strip(id)]
		if typ.kind == .array {
			name += '[${index}]'
			id = typ.target
		} else {
			field := &walk.lib.records[typ.record].fields[index]
			if field.name != '' { name += '.${field.name}' }
			id = field.type_id
		}
	}
	return walk.lib.declaration(type_id, name)
}

fn (scan &ScalarScan) has_scalar_data(lib &project.TypeLibrary, id int) bool {
	base := lib.strip(id)
	if base < 0 { return false }
	typ := &lib.types[base]
	match typ.kind {
		.integer, .enumeration {
			size, _ := lib.size_align(base) or { return false }
			return size <= 8 && scan.allows_width(int(size * 8))
		}
		.array { return typ.count > 0 && scan.has_scalar_data(lib, typ.target) }
		.record {
			for field in lib.records[typ.record].fields {
				if field.size > 0 && scan.has_scalar_data(lib, field.type_id) { return true }
			}
		}
		else {}
	}
	return false
}

fn (mut scan ScalarScan) walk_scalar_data(id int, at int, mut walk ScalarDataWalk) {
	if at >= walk.end { return }
	base := walk.lib.strip(id)
	if base < 0 { return }
	typ := &walk.lib.types[base]
	match typ.kind {
		.record {
			for i, field in walk.lib.records[typ.record].fields {
				if field.size == 0 || field.offset >= u64(walk.end - at) { continue }
				walk.path << i
				scan.walk_scalar_data(field.type_id, at + int(field.offset), mut walk)
				walk.path.delete_last()
			}
		}
		.array {
			size, _ := walk.lib.size_align(typ.target) or { return }
			if size == 0 || typ.count <= 0 || !scan.has_scalar_data(walk.lib, typ.target) { return }
			// The final element may straddle the end of initialized memory.
			// Recurse into that element so any fully initialized fields still count.
			count := math.min(u64(typ.count), (u64(walk.end - at) - 1) / size + 1)
			walk.path << 0
			for i in u64(0) .. count {
				walk.path[walk.path.len - 1] = int(i)
				scan.walk_scalar_data(typ.target, at + int(i * size), mut walk)
			}
			walk.path.delete_last()
		}
		.integer, .enumeration {
			size, _ := walk.lib.size_align(base) or { return }
			if size > 8 || size > u64(walk.end - at) { return }
			width := int(size * 8)
			if !scan.allows_width(width) { return }
			mut value := u64(0)
			for i in 0 .. int(size) {
				value |= u64((*walk.data)[at + i]) << (8 * i)
			}
			if scan.accepts(value, width) {
				address := walk.address + u64(at - walk.start)
				scan.matches << ScalarHit{
					...scalar_hit(value, width)
					address:      '0x${address:x}'
					data_address: '0x${walk.address:x}'
					operand:      -1
					kind:         'data'
					text:         walk.label(id)
				}
			}
		}
		else {}
	}
}

fn (s &Session) scan_defined_scalars(mut scan ScalarScan) ! {
	mut units := map[u64]DataUnitFact{}
	subjects := s.project.subjects()
	collect_typed_data(&s.img, &subjects, &s.annotations, &s.types, 0, ~u64(0), mut units)!
	if units.len == 0 { return }
	names := s.data_unit_names(0, ~u64(0))
	mut addresses := units.keys()
	addresses.sort()
	for address in addresses {
		span := s.img.file_span(address) or { continue }
		fact := units[address].clone()
		parsed := project.parse_type(&fact.typ.text, &s.types)!
		if !scan.has_scalar_data(&parsed.types, parsed.type_id) { continue }
		row := s.data_unit_row(&fact, &names)
		mut walk := ScalarDataWalk{
			lib:       &parsed.types
			root_type: parsed.type_id
			address:   address
			name:      row.name.clone()
			data:      &s.img.data
			start:     span.offset
			end:       span.offset + int(math.min(fact.size, u64(span.size)))
		}
		scan.walk_scalar_data(parsed.type_id, span.offset, mut walk)
	}
}
