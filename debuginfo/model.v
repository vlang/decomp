// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
// fd-names/debug.rs and dwarf.rs: owned debug facts and borrowed, bounded readers.
module debuginfo

import image
import libid
import os

pub enum Source {
	none_
	dwarf
	pdb
}

pub struct Info implements IClone {
pub mut:
	source    Source
	file      string
	functions []libid.DebugName
	data      []libid.DebugData
	records   map[string]RecordLayout
	notes     []string
}

fn (mut info Info) finish() {
	// Deduplicate before sorting, preserving the first entry from the debug stream.
	mut functions := []libid.DebugName{}
	mut function_addresses := map[u64]bool{}
	for f in info.functions {
		if f.address !in function_addresses {
			functions << f.clone()
			function_addresses[f.address] = true
		}
	}
	mut data := []libid.DebugData{}
	mut data_addresses := map[u64]bool{}
	for d in info.data {
		if d.address !in data_addresses {
			data << d.clone()
			data_addresses[d.address] = true
		}
	}
	functions.sort(a.address < b.address)
	data.sort(a.address < b.address)
	info.functions = functions
	info.data = data
}

pub fn (info &Info) function_at(address u64) ?libid.DebugName {
	mut low := 0
	mut high := info.functions.len
	for low < high {
		mid := low + (high - low) / 2
		if info.functions[mid].address < address { low = mid + 1 } else { high = mid }
	}
	if low < info.functions.len && info.functions[low].address == address {
		return info.functions[low].clone()
	}
	return none
}

pub fn (info &Info) data_at(address u64) ?string {
	mut low := 0
	mut high := info.data.len
	for low < high {
		mid := low + (high - low) / 2
		if info.data[mid].address < address { low = mid + 1 } else { high = mid }
	}
	if low < info.data.len && info.data[low].address == address {
		return info.data[low].name.clone()
	}
	return none
}

// load follows fd-pipeline/debuginfo.rs: explicit PDB errors are fatal; a mismatched
// automatically found sidecar is reported and ignored.
pub fn load(img &image.Image, image_path &string, explicit_pdb &string) !Info {
	if img.format != .pe {
		if explicit_pdb.len > 0 { return error('${*explicit_pdb}: a PDB belongs to a PE image') }
		return if img.format == .elf {
			load_elf_debug(img, image_path)
		} else {
			load_macho_debug(img, image_path)
		}
	}
	mut paths := []string{}
	if explicit_pdb.len > 0 {
		paths << explicit_pdb.clone()
	} else if cv := img.codeview {
		if os.is_abs_path(cv.path) { paths << cv.path.clone() }
		leaf := cv.path.replace('\\', '/').all_after_last('/')
		if leaf.len > 0 {
			path := os.join_path(os.dir(*image_path), leaf)
			if path !in paths { paths << path.clone() }
		}
	}
	mut notes := []string{}
	for path in paths {
		if explicit_pdb.len == 0 && !os.is_file(path) { continue }
		facts := libid.read_image_pdb(img, &path) or {
			if explicit_pdb.len > 0 { return error('${path}: ${err}') }
			notes << '${path}: ${err}: not used'
			continue
		}
		mut info := Info{ source: .pdb, file: path.clone(), functions: facts.functions.clone(), data: facts.data.clone(), notes: notes.clone() }
		for note in facts.notes { info.notes << '${path}: ${note}' }
		info.finish()
		return info
	}
	return Info{ notes: notes }
}

struct Span {
	start int
	end   int
}

struct Section {
	name  string
	span  Span
	flags u64
}

struct DwarfReader {
mut:
	at  int
	end int
}

fn (mut r DwarfReader) unsigned(file &[]u8, width int) !u64 {
	if width < 1 || width > 8 || r.at < 0 || r.end > file.len || r.at > r.end || width > r.end - r.at {
		return error('truncated DWARF integer')
	}
	mut value := u64(0)
	for i in 0 .. width { value |= u64(file[r.at + i]) << (8 * i) }
	r.at += width
	return value
}

fn (mut r DwarfReader) skip(size u64) !Span {
	if r.at < 0 || r.at > r.end || size > u64(r.end - r.at) {
		return error('truncated DWARF block')
	}
	span := Span{r.at, r.at + int(size)}
	r.at += int(size)
	return span
}

fn (mut r DwarfReader) uleb(file &[]u8) !u64 {
	mut value := u64(0)
	for i in 0 .. 10 {
		b := r.unsigned(file, 1)!
		if i == 9 && b & 0x7e != 0 { return error('DWARF ULEB128 overflows') }
		value |= (b & 0x7f) << (i * 7)
		if b & 0x80 == 0 { return value }
	}
	return error('unterminated DWARF ULEB128')
}

fn (mut r DwarfReader) sleb(file &[]u8) !i64 {
	mut value := u64(0)
	for i in 0 .. 10 {
		b := r.unsigned(file, 1)!
		if i == 9 && b & 0x7f !in [u64(0), u64(0x7f)] { return error('DWARF SLEB128 overflows') }
		value |= (b & 0x7f) << (i * 7)
		if b & 0x80 == 0 {
			bits := (i + 1) * 7
			if bits < 64 && b & 0x40 != 0 { value |= ~u64(0) << bits }
			return i64(value)
		}
	}
	return error('unterminated DWARF SLEB128')
}

fn (mut r DwarfReader) cstring(file &[]u8) !Span {
	start := r.at
	for r.at < r.end {
		if r.unsigned(file, 1)! == 0 { return Span{start, r.at - 1} }
	}
	return error('unterminated DWARF string')
}

fn uint_at(file &[]u8, at int, width int, end int) !u64 {
	mut r := DwarfReader{ at: at, end: end }
	return r.unsigned(file, width)
}

fn string_at(file &[]u8, span Span, offset u64) ?string {
	if span.start < 0 || span.end > file.len || span.start > span.end || offset >= u64(span.end - span.start) {
		return none
	}
	mut r := DwarfReader{ at: span.start + int(offset), end: span.end }
	s := r.cstring(file) or { return none }
	if s.start == s.end { return none }
	return file[s.start..s.end].bytestr()
}

fn indexed_at(file &[]u8, span Span, base u64, index u64, width int) ?u64 {
	if width <= 0 || span.start < 0 || span.start > span.end || span.end > file.len { return none }
	size := u64(span.end - span.start)
	if base > size || index > (size - base) / u64(width) { return none }
	offset := base + index * u64(width)
	if offset > size || u64(width) > size - offset { return none }
	return uint_at(file, span.start + int(offset), width, span.end) or { return none }
}
