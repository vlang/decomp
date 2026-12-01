// Native reader/writer for upstream fd-libid's FDLIBSIG v1 format.
module libid

import encoding.utf8
import os

pub const version = u32(1)
pub const own = u16(1)
pub const calls = u16(2)
pub const no_name = ~u32(0)

pub struct Entry {
pub mut:
	code    u64
	data    u64
	calls   u64
	len     u32
	name    u32
	library u16
	flags   u16
}

pub struct LibraryBuild implements IClone {
pub mut:
	name   string
	builds []string
}

pub struct Meta implements IClone {
pub mut:
	family    string
	toolsets  []string
	builds    []string
	origin    []string
	libraries []LibraryBuild
	component string
	linked    []string
}

pub struct SigFile implements IClone {
pub mut:
	meta      Meta
	names     []string
	libraries []string
	entries   []Entry
mut:
	buckets     []int
	source_size int
}

pub struct EntryRange {
pub:
	start int
	end   int
}

struct FileReader {
	data &[]u8
mut:
	pos int
}

fn (mut r FileReader) take(n u64) ![]u8 {
	if n > u64(r.data.len - r.pos) { return error('malformed signature file: truncated field') }
	start := r.pos
	r.pos += int(n)
	return (*r.data)[start..r.pos].clone()
}

fn (mut r FileReader) integer(n int) !u64 {
	if n > r.data.len - r.pos { return error('malformed signature file: truncated integer') }
	mut value := u64(0)
	for i in 0 .. n { value |= u64((*r.data)[r.pos + i]) << (8 * i) }
	r.pos += n
	return value
}

fn checked_text(bytes &[]u8, what string) !string {
	value := bytes.bytestr()
	if !utf8.validate_str(value) { return error('malformed signature file: ${what} is not UTF-8') }
	return value
}

// parse borrows bytes and returns independent, checked metadata and entry storage.
pub fn parse(bytes &[]u8) !SigFile {
	mut out := SigFile{ source_size: bytes.len }
	parse_into(bytes, mut out)!
	return out
}

pub fn read(path &string) !SigFile {
	bytes := os.read_bytes(*path)!
	return parse(&bytes)
}

fn parse_into(bytes &[]u8, mut out SigFile) ! {
	if bytes.len < 8 || (*bytes)[..8] != 'FDLIBSIG'.bytes() {
		return error('not a fast-decomp signature file')
	}
	mut r := FileReader{ data: bytes, pos: 8 }
	v := u32(r.integer(4)!)
	if v != version {
		return error('signature file version ${v}; this build reads version ${version}')
	}
	n_entries := r.integer(4)!
	n_names := r.integer(4)!
	n_libs := r.integer(4)!
	meta_len := r.integer(4)!
	names_len := r.integer(4)!
	meta_bytes := r.take(meta_len)!
	meta_text := checked_text(&meta_bytes, 'metadata')!
	out.meta = parse_meta(&meta_text)
	if n_libs > u64(bytes.len - r.pos) / 2 {
		return error('malformed signature file: library count')
	}
	for _ in u64(0) .. n_libs {
		n := r.integer(2)!
		text_bytes := r.take(n)!
		out.libraries << checked_text(&text_bytes, 'library name')!
	}
	if n_names + 1 > u64(bytes.len - r.pos) / 4 {
		return error('malformed signature file: name offsets')
	}
	mut offsets := []u32{cap: int(n_names + 1)}
	for _ in u64(0) .. n_names + 1 { offsets << u32(r.integer(4)!) }
	text_bytes := r.take(names_len)!
	text := checked_text(&text_bytes, 'names')!
	mut prev := u32(0)
	for i in 0 .. int(n_names) {
		start := offsets[i]
		end := offsets[i + 1]
		if start != prev || end < start || u64(end) > u64(text.len) {
			return error('malformed signature file: name offsets')
		}
		if !char_boundary(&text, int(start)) || !char_boundary(&text, int(end)) {
			return error('malformed signature file: name offsets split UTF-8')
		}
		out.names << text[int(start)..int(end)].clone()
		prev = end
	}
	if u64(bytes.len - r.pos) != n_entries * 40 {
		return error('malformed signature file: entry count')
	}
	mut previous := Entry{}
	for i in u64(0) .. n_entries {
		e := Entry{ code: r.integer(8)!, data: r.integer(8)!, calls: r.integer(8)!, len: u32(r.integer(4)!), name: u32(r.integer(4)!), library: u16(r.integer(2)!), flags: u16(r.integer(2)!) }
		_ = r.integer(4)!
		if (e.name != no_name && u64(e.name) >= n_names) || u64(e.library) >= if n_libs == 0 {
			u64(1)
		} else {
			n_libs
		} {
			return error('malformed signature file: entry refers to no name or library')
		}
		if (e.name == no_name) != (e.flags & own != 0) {
			return error('malformed signature file: entry flags')
		}
		if i > 0 && entry_compare(&previous, &e) > 0 {
			return error('malformed signature file: entries not sorted')
		}
		out.entries << e
		previous = e
	}
	mut next := 0
	for bucket in 0 .. 4096 {
		for next < out.entries.len && out.entries[next].code >> 52 < u64(bucket) { next++ }
		out.buckets << next
	}
	out.buckets << out.entries.len
}

fn char_boundary(text &string, at int) bool {
	return at == 0 || at == text.len || (at < text.len && (*text)[at] & 0xc0 != 0x80)
}

pub fn (f &SigFile) name(index u32) string {
	return if u64(index) < u64(f.names.len) { f.names[int(index)].clone() } else { '' }
}

pub fn (f &SigFile) library(index u16) string {
	return if int(index) < f.libraries.len { f.libraries[int(index)].clone() } else { '' }
}

pub fn (f &SigFile) size() int { return f.source_size }

pub fn (f &SigFile) entry(index u32) ?Entry {
	if u64(index) >= u64(f.entries.len) { return none }
	return f.entries[int(index)]
}

pub fn (f &SigFile) lookup(code u64) EntryRange {
	bucket := int(code >> 52)
	if f.buckets.len != 4097 { return EntryRange{} }
	mut lo := f.buckets[bucket]
	mut hi := f.buckets[bucket + 1]
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if f.entries[mid].code < code { lo = mid + 1 } else { hi = mid }
	}
	start := lo
	hi = f.buckets[bucket + 1]
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if f.entries[mid].code <= code { lo = mid + 1 } else { hi = mid }
	}
	return EntryRange{ start: start, end: lo }
}

pub fn (f &SigFile) lengths() []u32 {
	mut values := []u32{cap: f.entries.len}
	for entry in f.entries { values << entry.len }
	values.sort()
	return unique_u32(&values)
}

fn unique_u32(values &[]u32) []u32 {
	mut out := []u32{cap: values.len}
	for i in 0 .. values.len {
		value := (*values)[i]
		if out.len == 0 || out.last() != value { out << value }
	}
	return out
}

fn entry_compare(a &Entry, b &Entry) int {
	for pair in [[a.code, b.code]!, [a.data, b.data]!, [a.calls, b.calls]!, [u64(a.len), u64(b.len)]!,
		[u64(a.name), u64(b.name)]!, [u64(a.library), u64(b.library)]!, [u64(a.flags), u64(b.flags)]!] {
		if pair[0] < pair[1] { return -1 }
		if pair[0] > pair[1] { return 1 }
	}
	return 0
}

fn normalize_compare(a &Entry, b &Entry) int {
	for pair in [[a.code, b.code]!, [u64(a.len), u64(b.len)]!, [a.data, b.data]!, [a.calls, b.calls]!,
		[u64(a.flags), u64(b.flags)]!, [u64(a.name), u64(b.name)]!, [u64(a.library), u64(b.library)]!] {
		if pair[0] < pair[1] { return -1 }
		if pair[0] > pair[1] { return 1 }
	}
	return 0
}

pub struct Builder {
pub mut:
	meta    Meta
	entries []Entry
mut:
	names      []string
	name_index map[string]u32
	libraries  []string
}

pub struct MergeStats {
pub mut:
	read        int
	duplicates  int
	conflicts   int
	own_dropped int
}

pub fn (mut b Builder) intern_name(name &string) u32 {
	if *name in b.name_index { return b.name_index[*name] }
	id := u32(b.names.len)
	b.names << name.clone()
	b.name_index[name.clone()] = id
	return id
}

pub fn (mut b Builder) intern_library(library &string) !u16 {
	for i, value in b.libraries { if value == *library { return u16(i) } }
	if b.libraries.len >= 65536 { return error('signature file exceeds 65536 libraries') }
	b.libraries << library.clone()
	return u16(b.libraries.len - 1)
}

pub fn (b &Builder) name(index u32) string {
	return if u64(index) < u64(b.names.len) { b.names[int(index)].clone() } else { '' }
}

pub fn (mut b Builder) add_file(file &SigFile) ! {
	if (b.entries.len > 0 || b.meta.family.len > 0) && b.meta.family != file.meta.family {
		current := if b.meta.family.len > 0 { b.meta.family.clone() } else { '(unspecified)' }
		incoming := if file.meta.family.len > 0 {
			file.meta.family.clone()
		} else {
			'(unspecified)'
		}
		return error('cannot merge signature families ${current} and ${incoming}; merge each architecture/toolset family into a separate file')
	}
	b.meta.absorb(&file.meta)
	for e in file.entries {
		name_text := file.name(e.name)
		lib_text := file.library(e.library)
		name_id := if e.name == no_name { no_name } else { b.intern_name(&name_text) }
		library_id := b.intern_library(&lib_text)!
		b.entries << Entry{ ...e, name: name_id, library: library_id }
	}
}

pub fn (mut b Builder) retain_libraries(keep &[]string) {
	mut entries := []Entry{}
	for entry in b.entries {
		if entry.flags & own != 0 || (int(entry.library) < b.libraries.len && b.libraries[int(entry.library)] in *keep) {
			entries << entry
		}
	}
	b.entries = entries
	mut libraries := []LibraryBuild{}
	for library in b.meta.libraries { if library.name in *keep { libraries << library.clone() } }
	b.meta.libraries = libraries
	b.meta.derive()
}

pub fn (mut b Builder) normalize() MergeStats {
	mut stats := MergeStats{ read: b.entries.len }
	b.entries.sort_with_compare(normalize_compare)
	mut entries := []Entry{cap: b.entries.len}
	for e in b.entries {
		if entries.len > 0 {
			p := entries.last()
			if e.code == p.code && e.len == p.len && e.data == p.data && e.calls == p.calls && e.flags == p.flags && e.name == p.name {
				stats.duplicates++
				continue
			}
		}
		entries << e
	}
	mut kept := []Entry{cap: entries.len}
	mut i := 0
	for i < entries.len {
		mut j := i
		mut only_own := true
		for j < entries.len && entries[j].code == entries[i].code && entries[j].len == entries[i].len {
			if entries[j].flags & own == 0 { only_own = false }
			j++
		}
		if only_own {
			stats.own_dropped += j - i
		} else {
			mut k := i
			for k < j {
				mut m := k
				mut first := no_name
				mut several := false
				for m < j && entries[m].data == entries[k].data {
					e := entries[m]
					if e.flags & own == 0 {
						if first != no_name && first != e.name { several = true }
						if first == no_name { first = e.name }
					}
					kept << e
					m++
				}
				if several { stats.conflicts++ }
				k = m
			}
		}
		i = j
	}
	b.entries = kept
	return stats
}

fn put_integer(mut out []u8, value u64, size int) {
	for i in 0 .. size { out << u8(value >> (8 * i)) }
}

// write validates references, normalizes entries and emits deterministic upstream-compatible bytes.
pub fn (mut b Builder) write() ![]u8 {
	_ = b.normalize()
	mut out := []u8{}
	b.write_into(mut out)!
	return out
}

fn (b &Builder) write_into(mut out []u8) ! {
	mut remap := []u32{len: b.names.len, init: no_name}
	mut lib_remap := []u32{len: b.libraries.len, init: no_name}
	mut names := []string{}
	mut libraries := []string{}
	mut entries := b.entries.clone()
	for i in 0 .. entries.len {
		mut e := entries[i]
		if (e.name == no_name) != (e.flags & own != 0) {
			return error('signature entry has inconsistent own-code flag')
		}
		if e.name != no_name {
			if u64(e.name) >= u64(b.names.len) { return error('signature entry has invalid name') }
			if remap[int(e.name)] == no_name {
				remap[int(e.name)] = u32(names.len)
				names << b.names[int(e.name)].clone()
			}
			e.name = remap[int(e.name)]
		}
		if int(e.library) >= b.libraries.len { return error('signature entry has invalid library') }
		if lib_remap[int(e.library)] == no_name {
			lib_remap[int(e.library)] = u32(libraries.len)
			libraries << b.libraries[int(e.library)].clone()
		}
		e.library = u16(lib_remap[int(e.library)])
		entries[i] = e
	}
	entries.sort_with_compare(entry_compare)
	if libraries.len == 0 { libraries << '' }
	meta := b.meta.text()
	mut names_len := u64(0)
	for name in names { names_len += u64(name.len) }
	if names_len > u64(no_name) || u64(meta.len) > u64(no_name) {
		return error('signature text exceeds format limits')
	}
	out << 'FDLIBSIG'.bytes()
	for value in [u64(version), u64(entries.len), u64(names.len), u64(libraries.len), u64(meta.len),
		names_len] {
		put_integer(mut out, value, 4)
	}
	out << meta.bytes()
	for library in libraries {
		if library.len > 65535 { return error('signature library name exceeds 65535 bytes') }
		put_integer(mut out, u64(library.len), 2)
		out << library.bytes()
	}
	mut at := u64(0)
	put_integer(mut out, at, 4)
	for name in names {
		at += u64(name.len)
		put_integer(mut out, at, 4)
	}
	for name in names { out << name.bytes() }
	for e in entries {
		put_integer(mut out, e.code, 8)
		put_integer(mut out, e.data, 8)
		put_integer(mut out, e.calls, 8)
		put_integer(mut out, u64(e.len), 4)
		put_integer(mut out, u64(e.name), 4)
		put_integer(mut out, u64(e.library), 2)
		put_integer(mut out, u64(e.flags), 2)
		put_integer(mut out, 0, 4)
	}
}

pub fn merge(files &[]SigFile) !(Builder, MergeStats) {
	mut builder := Builder{}
	merge_into(files, mut builder)!
	stats := builder.normalize()
	return builder, stats
}

fn merge_into(files &[]SigFile, mut builder Builder) ! {
	for file in files { builder.add_file(file)! }
}
