// SPDX-License-Identifier: MIT
module debuginfo

import os

fn split_debug_paths(file &[]u8, sections &map[string]Span, unit &Unit, executable &string) []string {
	name := string_attr(file, sections, unit, 0, 0x76) or { return []string{} }
	dir := os.dir(os.abs_path(*executable))
	adjacent := os.join_path(dir, os.file_name(name))
	if os.is_abs_path(name) {
		if name == adjacent { return [name.clone()] }
		return [name.clone(), adjacent.clone()]
	}
	mut paths := [os.join_path(dir, name)]
	if adjacent != paths[0] { paths << adjacent.clone() }
	if compilation := string_attr(file, sections, unit, 0, 0x1b) {
		recorded := if os.is_abs_path(compilation) {
			os.join_path(compilation, name)
		} else {
			os.join_path(dir, compilation, name)
		}
		if recorded !in paths { paths << recorded.clone() }
	}
	return paths
}

fn recover_split_unit(file &[]u8, sections &map[string]Span, skeleton &Unit, path &string, mut refs DwarfReferences, mut info Info) {
	paths := split_debug_paths(file, sections, skeleton, path)
	for candidate in paths {
		if !os.is_file(candidate) { continue }
		read_split_file(file, sections, skeleton, &candidate, mut refs, mut info) or {
			info.notes << '${candidate}: ${err}'
			continue
		}
		return
	}
}

fn read_split_file(linked &[]u8, linked_sections &map[string]Span, skeleton &Unit, path &string, mut parent DwarfReferences, mut info Info) ! {
	file := os.read_bytes(*path)!
	raw := elf_sections(&file)!
	mut sections := []Section{}
	for section in raw {
		if section.name == '.debug_cu_index' { return error('DWARF packages are unsupported') }
		if section.name.ends_with('.dwo') {
			sections << Section{ ...section, name: section.name[..section.name.len - 4].clone() }
		}
	}
	mut data, mut spans := unpack_debug_sections(&file, &sections)!
	if address := linked_sections['.debug_addr'] {
		if address.end - address.start > max_unpacked_debug_size - data.len {
			return error('split DWARF address table exceeds the debug section limit')
		}
		begin := data.len
		data << (*linked)[address.start..address.end]
		spans['.debug_addr'] = Span{begin, data.len}
	}
	span := spans['.debug_info'] or { return error('split file has no .debug_info.dwo') }
	mut refs := index_dwarf_references(&data, &spans, span, true, mut info)
	refs.conflicting_records = parent.conflicting_records.clone()
	for i in 0 .. refs.type_units.len {
		configure_split_bases(&spans, skeleton, mut refs.type_units[i])
	}
	for header in refs.headers {
		if header.unit_type != 5 || header.signature != skeleton.signature || header.address_size != skeleton.address_size {
			continue
		}
		mut unit := header.clone()
		configure_split_bases(&spans, skeleton, mut unit)
		parse_unit(&data, &spans, mut unit)!
		collect_unit(&data, &spans, &unit, mut refs, mut info)
		collect_type_units(&data, &spans, mut refs, mut info)
		parent.conflicting_records = refs.conflicting_records.clone()
		return
	}
	return error('split DWARF identity mismatch')
}

fn configure_split_bases(sections &map[string]Span, skeleton &Unit, mut unit Unit) {
	initial_length := if unit.offset_size == 8 { u64(12) } else { u64(4) }
	unit.address_base = skeleton.address_base
	unit.low_pc = skeleton.low_pc
	if '.debug_str_offsets' in sections { unit.string_base = initial_length + 4 }
	if '.debug_rnglists' in sections { unit.range_base = initial_length + 8 }
	if '.debug_loclists' in sections { unit.location_base = initial_length + 8 }
}
