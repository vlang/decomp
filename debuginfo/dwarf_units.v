// Resolve references across compile and type units before collecting facts.
module debuginfo

import image

struct UnitContext {
	version       int
	address_size  int
	offset_size   int
	address_base  u64
	range_base    u64
	location_base u64
	low_pc        u64
	arch          image.Arch
}

fn (unit &Unit) context_for(index int) Unit {
	if index >= 0 && index < unit.dies.len {
		i := unit.dies[index].unit
		if i >= 0 && i < unit.contexts.len {
			c := unit.contexts[i]
			return Unit{ version: c.version, address_size: c.address_size, offset_size: c.offset_size, address_base: c.address_base, range_base: c.range_base, location_base: c.location_base, low_pc: c.low_pc, arch: c.arch }
		}
	}
	return Unit{ version: unit.version, address_size: unit.address_size, offset_size: unit.offset_size, address_base: unit.address_base, range_base: unit.range_base, location_base: unit.location_base, low_pc: unit.low_pc, arch: unit.arch }
}

fn parse_units(input &DwarfInput, defaults &Unit, mut notes []string) []Unit {
	mut units := []Unit{}
	for section_name in ['.debug_info', '.debug_types'] {
		span := input.sections[section_name] or { continue }
		mut r := DwarfReader{ at: span.start, end: span.end }
		for r.at < r.end {
			mut unit := unit_header_kind(&input.data, mut r, section_name == '.debug_types') or {
				notes << 'DWARF unit headers: ${err} (remaining units in ${section_name} not read)'
				break
			}
			unit.arch = input.arch
			parse_unit(&input.data, &input.sections, mut unit) or {
				notes << 'DWARF unit at ${unit.start}: ${err}'
				continue
			}
			if unit.unit_type in [u64(5), 6] || unit.dwo_id != 0 {
				if unit.attr(0, 0x73) == none { unit.address_base = defaults.address_base }
				if unit.attr(0, 0x11) == none { unit.low_pc = defaults.low_pc }
			}
			units << unit
		}
	}
	return units
}

fn resolve_units(input &DwarfInput, units &[]Unit) Unit {
	mut joined := Unit{ address_size: 8, arch: input.arch }
	mut signatures := map[u64]u64{}
	for unit in units {
		if unit.type_signature != 0 && unit.type_offset in unit.by_offset {
			signatures[unit.type_signature] = u64(unit.start) + unit.type_offset
		}
	}
	info_base := input.sections['.debug_info'].start
	for number in 0 .. units.len {
		unit := &(*units)[number]
		die_base := joined.dies.len
		attr_base := joined.attrs.len
		joined.contexts << UnitContext{ version: unit.version, address_size: unit.address_size, offset_size: unit.offset_size, address_base: unit.address_base, range_base: unit.range_base, location_base: unit.location_base, low_pc: unit.low_pc, arch: unit.arch }
		for attr in unit.attrs {
			mut value := attr.value
			mut kind := attr.kind
			match kind {
				.reference {
					if value in unit.by_offset {
						value += u64(unit.start)
					} else {
						kind = .unsupported
					}
				}
				.external_reference {
					if value <= ~u64(0) - u64(info_base) {
						value += u64(info_base)
						kind = .reference
					} else {
						kind = .unsupported
					}
				}
				.signature_reference {
					if target := signatures[value] {
						value = target
						kind = .reference
					} else {
						kind = .unsupported
					}
				}
				.string_index {
					if offset := indexed_at(&input.data, input.sections['.debug_str_offsets'], unit.string_base, value, unit.offset_size) {
						value = offset
						kind = .string_offset
					} else {
						kind = .unsupported
					}
				}
				.address_index {
					if address := attr_address(&input.data, &input.sections, unit, attr) {
						value = address
						kind = .address
					} else {
						kind = .unsupported
					}
				}
				else {}
			}
			joined.attrs << Attr{ name: attr.name, kind: kind, value: value, span: attr.span }
		}
		for die in unit.dies {
			offset := u64(unit.start) + die.offset
			joined.by_offset[offset] = joined.dies.len
			joined.dies << Die{
				offset: offset
				tag:    die.tag
				parent: if die.parent >= 0 {
					die_base + die.parent
				} else {
					-1
				}
				depth:  die.depth
				first:  attr_base + die.first
				count:  die.count
				unit:   number
			}
		}
	}
	return joined
}

fn read_dwarf_input(input &DwarfInput, defaults &Unit) !Info {
	span := input.sections['.debug_info'] or { return error('no .debug_info section') }
	if span.start >= span.end { return error('no .debug_info section') }
	mut info := Info{ source: .dwarf }
	units := parse_units(input, defaults, mut info.notes)
	joined := resolve_units(input, &units)
	collect_unit(&input.data, &input.sections, &joined, mut info)
	info.finish()
	return info
}
