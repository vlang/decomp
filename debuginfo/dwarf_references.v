// SPDX-License-Identifier: MIT
module debuginfo

// Keep only headers for the common case. Decode external target units when
// referenced and cache the recovered type, allowing large local units to drop
// their DIE tables after collection.
struct DwarfReferences {
mut:
	headers             []Unit
	type_units          []Unit
	signatures          map[u64]int
	types               map[u64]TypeText
	info_start          int
	conflicting_records map[string]bool
}

fn index_dwarf_references(file &[]u8, sections &map[string]Span, span Span, split bool, mut info Info) DwarfReferences {
	mut refs := DwarfReferences{ info_start: span.start }
	mut r := DwarfReader{ at: span.start, end: span.end }
	for r.at < r.end {
		header := unit_header(file, mut r) or {
			info.notes << 'DWARF unit headers: ${err} (the units after it are not read)'
			break
		}
		if header.unit_type == 2 || (split && header.unit_type == 6) {
			refs.signatures[header.signature] = refs.type_units.len
			refs.type_units << header.clone()
		}
		refs.headers << header.clone()
	}
	types := sections['.debug_types']
	mut tr := DwarfReader{ at: types.start, end: types.end }
	for tr.at < tr.end {
		header := unit_header_kind(file, mut tr, true) or {
			info.notes << 'DWARF type unit headers: ${err}'
			break
		}
		if header.signature in refs.signatures { continue }
		refs.signatures[header.signature] = refs.type_units.len
		refs.type_units << header.clone()
	}
	return refs
}

fn (refs &DwarfReferences) target(attr Attr) ?(Unit, u64) {
	if attr.kind == .type_signature {
		index := refs.signatures[attr.value] or { return none }
		unit := &refs.type_units[index]
		if unit.type_offset < u64(unit.body - unit.start) || unit.type_offset >= u64(unit.end - unit.start) {
			return none
		}
		return unit.clone(), unit.type_offset
	}
	if attr.kind != .section_reference || attr.value > u64(0x7fffffff - refs.info_start) {
		return none
	}
	address := refs.info_start + int(attr.value)
	mut low := 0
	mut high := refs.headers.len
	for low < high {
		mid := low + (high - low) / 2
		unit := &refs.headers[mid]
		if address < unit.start {
			high = mid
		} else if address >= unit.end {
			low = mid + 1
		} else {
			if address < unit.body || unit.unit_type !in [u64(1), 2, 3] { return none }
			return unit.clone(), u64(address - unit.start)
		}
	}
	return none
}
