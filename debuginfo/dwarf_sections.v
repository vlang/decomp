// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module debuginfo

import image

// ELF section headers include nonloaded debug sections, which image mappings omit.
fn elf_sections(file &[]u8) ![]Section {
	if file.len < 64 || file[0] != 0x7f || file[1] != `E` || file[2] != `L` || file[3] != `F` || file[4] != 2 || file[5] != 1 {
		return error('not an ELF64 little-endian file with section headers')
	}
	shoff := uint_at(file, 0x28, 8, file.len)!
	entsize := uint_at(file, 0x3a, 2, file.len)!
	mut count := uint_at(file, 0x3c, 2, file.len)!
	mut names := uint_at(file, 0x3e, 2, file.len)!
	if entsize < 64 || shoff > u64(file.len) || entsize > u64(file.len) - shoff {
		return error('invalid ELF section table')
	}
	// ELF extended numbering stores count/name index in section zero.
	if count == 0 { count = uint_at(file, int(shoff) + 32, 8, file.len)! }
	if names == 0xffff { names = uint_at(file, int(shoff) + 40, 4, file.len)! }
	if count == 0 || count > (u64(file.len) - shoff) / entsize || names >= count {
		return error('invalid ELF section count')
	}
	names_header := int(shoff + names * entsize)
	name_offset := uint_at(file, names_header + 24, 8, file.len)!
	name_size := uint_at(file, names_header + 32, 8, file.len)!
	if name_offset > u64(file.len) || name_size > u64(file.len) - name_offset {
		return error('invalid ELF section names')
	}
	name_span := Span{int(name_offset), int(name_offset + name_size)}
	mut out := []Section{}
	for i in u64(0) .. count {
		at := int(shoff + i * entsize)
		name := string_at(file, name_span, uint_at(file, at, 4, file.len)!) or { continue }
		kind := uint_at(file, at + 4, 4, file.len)!
		flags := uint_at(file, at + 8, 8, file.len)!
		offset := uint_at(file, at + 24, 8, file.len)!
		size := uint_at(file, at + 32, 8, file.len)!
		if kind == 8 { continue }
		if offset > u64(file.len) || size > u64(file.len) - offset { continue }
		out << Section{ name: name.clone(), span: Span{int(offset), int(offset + size)}, flags: flags }
	}
	return out
}

pub fn has_dwarf(file &[]u8) bool {
	return has_dwarf_for_arch(file, .x86_64) || has_dwarf_for_arch(file, .aarch64)
}

fn has_dwarf_for_arch(file &[]u8, arch image.Arch) bool {
	mut sections := []Section{}
	if file.len >= 4 && file[0] == 0x7f && file[1] == `E` {
		sections = elf_sections(file) or { return false }
	} else {
		found, _ := macho_debug_sections(file, arch) or { return false }
		sections = found.clone()
	}
	for s in sections {
		if s.name in ['.debug_info', '.zdebug_info', '.debug_info.dwo', '.zdebug_info.dwo'] && s.span.end > s.span.start {
			return true
		}
	}
	return false
}

fn section_map(sections &[]Section) map[string]Span {
	mut out := map[string]Span{}
	for s in sections { if s.name !in out { out[s.name] = s.span } }
	return out
}

struct AttrSpec {
	name     u64
	form     u64
	implicit i64
}

struct Abbrev implements IClone {
	tag      u64
	children bool
	attrs    []AttrSpec
}

fn abbreviations(file &[]u8, span Span, offset u64) !map[u64]Abbrev {
	if span.start < 0 || span.end > file.len || span.start > span.end || offset >= u64(span.end - span.start) {
		return error('invalid DWARF abbreviation offset')
	}
	mut r := DwarfReader{ at: span.start + int(offset), end: span.end }
	mut out := map[u64]Abbrev{}
	for r.at < r.end {
		code := r.uleb(file)!
		if code == 0 { return out }
		if code in out { return error('duplicate DWARF abbreviation') }
		tag := r.uleb(file)!
		children := r.unsigned(file, 1)!
		if children > 1 { return error('invalid DWARF children flag') }
		mut attrs := []AttrSpec{}
		for {
			name := r.uleb(file)!
			form := r.uleb(file)!
			if name == 0 && form == 0 { break }
			if name == 0 || form == 0 { return error('invalid DWARF abbreviation attribute') }
			implicit := if form == 0x21 { r.sleb(file)! } else { i64(0) }
			attrs << AttrSpec{name, form, implicit}
		}
		out[code] = Abbrev{ tag: tag, children: children != 0, attrs: attrs }
	}
	return error('unterminated DWARF abbreviation table')
}
