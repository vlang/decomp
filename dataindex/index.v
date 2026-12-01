// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
module dataindex

import image

pub enum TargetKind {
	other
	string_
	global_
}

pub struct Target {
pub:
	kind         TargetKind
	string_entry StringEntry
	global       Global
}

fn object_at(img &image.Image, va u64) ?image.Symbol {
	// Prefer the closest sized containing object; a zero-sized symbol matches
	// only its exact address. Function/debug symbols cannot hide a data object.
	mut selected := -1
	for i, symbol in img.symbols {
		if symbol.kind != .object || va < symbol.address || (va != symbol.address && va - symbol.address >= symbol.size) {
			continue
		}
		if selected < 0 || symbol.address > img.symbols[selected].address || (symbol.address == img.symbols[selected].address && symbol.size > img.symbols[selected].size) {
			selected = i
		}
	}
	if selected >= 0 { return img.symbols[selected] }
	return none
}

pub fn classify(img &image.Image, va u64, kinds u8, width_mask u8, allow_text bool) Target {
	section := section_at(img, va) or { return Target{} }
	if section.kind !in [.readonly, .data, .bss] || kinds & (read | write | address | argument | stored) == 0 {
		return Target{}
	}
	for imported in img.imports { if imported.slot == va && va != 0 { return Target{} } }
	mapping := img.mapping_at(va) or { return Target{} }
	mut start := va
	mut size := u64(0)
	mut has_object := false
	if symbol := object_at(img, va) {
		start = symbol.address
		size = symbol.size
		has_object = true
	}
	if allow_text && !has_object && section.kind != .bss {
		if run := string_at(img, va) {
			return Target{ kind: .string_, string_entry: StringEntry{va, run.len, run.encoding, true, mapping.writable} }
		}
	}
	return Target{ kind: .global_, global: Global{start, section.kind, mapping.relro, size, width_mask, kinds} }
}

pub fn used_as_table(uses &[]Use, va u64, len int, encoding Encoding) bool {
	unit := encoding.unit()
	amount := u64(len) + u64(unit)
	end := if amount > ~u64(0) - va { ~u64(0) } else { va + amount }
	narrow := u8(unit | (unit - 1))
	for use in *uses {
		if use.va < va { continue }
		if use.va >= end { break }
		is_indexed := use.va == va && use.kinds & indexed != 0
		if use.widths & ~narrow != 0 || (is_indexed && (use.widths == 0 || unit > 1)) {
			return true
		}
	}
	return false
}

pub fn classify_use(img &image.Image, uses &[]Use, use Use) Target {
	result := classify(img, use.va, use.kinds, use.widths, true)
	if result.kind == .string_ && used_as_table(uses, result.string_entry.va, result.string_entry.len, result.string_entry.encoding) {
		return classify(img, use.va, use.kinds, use.widths, false)
	}
	return result
}

pub fn build(img &image.Image, statics &Statics, lists &[][]Use) Index {
	mut xrefs := []Xref{}
	mut starts := []int{}
	mut targets := []Use{}
	for f, list in *lists {
		starts << xrefs.len
		mut sorted := list.clone()
		merge_uses(mut sorted)
		for use in sorted { xrefs << Xref{f, use.va, use.kinds, use.widths} }
		targets << sorted
	}
	starts << xrefs.len
	merge_uses(mut targets)
	mut by_target := xrefs.clone()
	by_target.sort_with_compare(fn (a &Xref, b &Xref) int {
		if a.va != b.va { return if a.va < b.va { -1 } else { 1 } }
		return a.function - b.function
	})
	mut strings := []StringEntry{}
	mut globals := []Global{}
	mut referenced := map[u64]bool{}
	mut referenced_wide := map[u64]int{}
	for use in targets {
		found := classify(img, use.va, use.kinds, use.widths, true)
		if found.kind == .string_ {
			strings << found.string_entry
			referenced[use.va] = true
			if found.string_entry.encoding == .utf16 {
				referenced_wide[use.va] = found.string_entry.len
			}
		}
		if found.kind == .global_ { globals << found.global }
	}
	for list in *lists {
		for use in list {
			if use.va !in referenced { continue }
			found := classify_use(img, &list, use)
			if found.kind == .global_ { globals << found.global }
		}
	}
	globals.sort(a.va < b.va)
	mut merged := []Global{}
	for global in globals {
		if merged.len > 0 && merged[merged.len - 1].va == global.va {
			merged[merged.len - 1].kinds |= global.kinds
			merged[merged.len - 1].widths |= global.widths
		} else {
			merged << global
		}
	}
	mut utf8_end := u64(0)
	for run in statics.runs {
		if run.encoding == .utf8 { utf8_end = run.va + u64(run.len) }
		if run.va in referenced { continue }
		span := img.file_span(run.va) or { continue }
		// The last byte of UTF-8 text and its NUL can form a UTF-16 code
		// unit. Prefer the independently referenced wide string immediately
		// after it when both candidates share the same terminator.
		if run.encoding == .utf16 && run.va + 1 == utf8_end
			&& referenced_wide[run.va + 2] == run.len - 2 {
			continue
		}
		if run.len > span.size || !plausible(&img.data[span.offset..span.offset + run.len], run.encoding) {
			continue
		}
		mapping := img.mapping_at(run.va) or { continue }
		strings << StringEntry{run.va, run.len, run.encoding, false, mapping.writable}
	}
	strings.sort_with_compare(fn (a &StringEntry, b &StringEntry) int {
		if a.va != b.va { return if a.va < b.va { -1 } else { 1 } }
		if a.referenced != b.referenced { return if a.referenced { -1 } else { 1 } }
		return int(a.encoding) - int(b.encoding)
	})
	mut unique := []StringEntry{}
	for item in strings {
		if unique.len == 0 || unique[unique.len - 1].va != item.va { unique << item }
	}
	return Index{ strings: unique, globals: merged, xrefs: xrefs, by_target: by_target, starts: starts }
}

pub fn (index &Index) uses_of(function int) []Xref {
	if function < 0 || function + 1 >= index.starts.len { return []Xref{} }
	return index.xrefs[index.starts[function]..index.starts[function + 1]].clone()
}

fn target_start(refs &[]Xref, va u64) int {
	mut lo := 0
	mut hi := refs.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if refs[mid].va < va { lo = mid + 1 } else { hi = mid }
	}
	return lo
}

pub fn (index &Index) uses_in(lo u64, hi u64) []Xref {
	if hi <= lo { return []Xref{} }
	a := target_start(&index.by_target, lo)
	b := target_start(&index.by_target, hi)
	return index.by_target[a..b].clone()
}

pub fn (index &Index) uses_at(va u64) []Xref {
	mut out := []Xref{}
	for i := target_start(&index.by_target, va); i < index.by_target.len && index.by_target[i].va == va; i++ {
		out << index.by_target[i]
	}
	return out
}

pub fn (index &Index) global_containing(va u64) ?Global {
	mut lo := 0
	mut hi := index.globals.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if index.globals[mid].va <= va { lo = mid + 1 } else { hi = mid }
	}
	if lo == 0 { return none }
	g := index.globals[lo - 1]
	if g.va == va || va - g.va < g.size { return g }
	return none
}

pub fn (index &Index) installers(va u64) []int {
	mut out := []int{}
	for x in index.uses_at(va) { if x.kinds & stored != 0 { out << x.function } }
	return out
}
