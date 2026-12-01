module metadata

import math
import encoding.utf8
import image

struct SourceRun {
	address u64
	length  int
	wide    bool
}

struct SourceRange {
	start u64
	end   u64
}

struct SourceTextKind {
	path     bool
	function bool
}

struct SourceTexts {
mut:
	texts      []string
	kinds      []SourceTextKind
	by_address map[u64]int
	by_text    map[string]int
}

fn source_read_text(img &image.Image, address u64, wide bool) ?string {
	mapping := img.mapping_at(address) or { return none }
	if mapping.writable && !mapping.relro { return none }
	span := img.file_span(address) or { return none }
	if wide {
		if address & 1 != 0 { return none }
		mut out := []u8{cap: 64}
		for i in 0 .. math.min(span.size / 2, max_source_text + 1) {
			at := span.offset + 2 * i
			unit := u32(img.data[at]) | (u32(img.data[at + 1]) << 8)
			if unit == 0 {
				if out.len > 0 { return out.bytestr() }
				return none
			}
			if (unit < 0x20 && unit !in [u32(9), 10]) || (unit >= 0x7f && unit <= 0x9f) || (unit >= 0xd800 && unit <= 0xdfff) {
				return none
			}
			if unit < 0x80 {
				out << u8(unit)
			} else if unit < 0x800 {
				out << u8(0xc0 | (unit >> 6))
				out << u8(0x80 | (unit & 63))
			} else {
				out << u8(0xe0 | (unit >> 12))
				out << u8(0x80 | ((unit >> 6) & 63))
				out << u8(0x80 | (unit & 63))
			}
		}
		return none
	}
	for n in 0 .. math.min(span.size, max_source_text + 1) {
		if img.data[span.offset + n] == 0 {
			if n == 0 { return none }
			bytes := &img.data[span.offset..span.offset + n]
			if !utf8.validate(bytes.data, bytes.len) { return none }
			return bytes.bytestr()
		}
	}
	return none
}

// The fd-data string-run grammar, kept allocation-free until a path is needed.
fn source_utf8_width(data &[]u8, at int, end int) int {
	c := (*data)[at]
	if c in [u8(9), 10, 13] || (c >= 0x20 && c < 0x7f) { return 1 }
	n := if c >= 0xc2 && c <= 0xdf {
		2
	} else if c >= 0xe0 && c <= 0xef {
		3
	} else if c >= 0xf0 && c <= 0xf4 {
		4
	} else {
		0
	}
	if n == 0 || n > end - at { return 0 }
	mut point := u32(c & u8(0x7f >> n))
	for i in 1 .. n {
		byte := (*data)[at + i]
		if byte & 0xc0 != 0x80 { return 0 }
		point = (point << 6) | u32(byte & 63)
	}
	if point < 0xa0 || (n == 3 && point < 0x800) || (n == 4 && point < 0x10000) || (point >= 0xd800 && point <= 0xdfff) || point > 0x10ffff {
		return 0
	}
	return n
}

// Executable mappings may contain read-only data sections, as in ELF files
// linked without separate code segments. Only those section spans are data;
// never scan instruction bytes merely because their mapping is readable.
fn source_readonly_ranges(img &image.Image, mapping &image.Mapping, file_size int) []SourceRange {
	if file_size <= 0 || mapping.va > ~u64(0) - u64(file_size) { return []SourceRange{} }
	end := mapping.va + u64(file_size)
	if !mapping.executable { return [SourceRange{mapping.va, end}] }
	mut ranges := []SourceRange{}
	for section in img.sections {
		if section.kind != .readonly || !section.readable || section.writable || section.executable {
			continue
		}
		size := math.min(section.size, section.file_size)
		if size == 0 || section.address > ~u64(0) - size { continue }
		start := math.max(mapping.va, section.address)
		stop := math.min(end, section.address + size)
		if start < stop { ranges << SourceRange{start, stop} }
	}
	ranges.sort(a.start < b.start)
	mut merged := []SourceRange{}
	for range in ranges {
		if merged.len > 0 && range.start <= merged.last().end {
			previous := merged.last()
			merged[merged.len - 1] = SourceRange{previous.start, math.max(previous.end, range.end)}
		} else {
			merged << range
		}
	}
	return merged
}

fn source_string_runs(img &image.Image) []SourceRun {
	mut out := []SourceRun{}
	for mapping in img.mappings {
		if !mapping.readable || (mapping.writable && !mapping.relro) { continue }
		span := img.file_span(mapping.va) or { continue }
		for range in source_readonly_ranges(img, &mapping, span.size) {
			offset := span.offset + int(range.start - mapping.va)
			end := offset + int(range.end - range.start)
			mut start := offset
			mut at := start
			for at < end {
				if img.data[at] == 0 {
					len := at - start
					if len >= 4 && len <= 65536 {
						out << SourceRun{range.start + u64(start - offset), len, false}
					}
					at++
					start = at
					continue
				}
				n := source_utf8_width(&img.data, at, end)
				if n > 0 {
					at += n
				} else {
					at++
					start = at
				}
			}
			at = offset + int(range.start & 1)
			start = at
			for at + 1 < end {
				unit := u16(img.data[at]) | (u16(img.data[at + 1]) << 8)
				if unit == 0 {
					len := at - start
					if len >= 8 && len <= 65536 {
						out << SourceRun{range.start + u64(start - offset), len, true}
					}
					start = at + 2
				} else if !(unit in [u16(9), 10, 13] || (unit >= 0x20 && unit <= 0x7e) || (unit >= 0xa0 && unit <= 0xff)) {
					start = at + 2
				}
				at += 2
			}
		}
	}
	out.sort_with_compare(source_run_compare)
	return out
}

fn source_run_compare(a &SourceRun, b &SourceRun) int {
	if a.address != b.address { return if a.address < b.address { -1 } else { 1 } }
	return if a.wide == b.wide {
		0
	} else if a.wide {
		1
	} else {
		-1
	}
}

fn source_path_runs(img &image.Image, runs &[]SourceRun) []SourceRange {
	mut out := []SourceRange{}
	for run in runs {
		if run.length > 2 * max_source_text { continue }
		if text := source_read_text(img, run.address, run.wide) {
			if _ := source_path(&text) {
				out << SourceRange{run.address, run.address + u64(run.length)}
			}
		}
	}
	out.sort(a.start < b.start)
	return out
}

fn source_path_contains(paths &[]SourceRange, address u64) bool {
	mut lo := 0
	mut hi := paths.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if paths[mid].start <= address { lo = mid + 1 } else { hi = mid }
	}
	for i in math.max(0, lo - 4) .. lo { if address < paths[i].end { return true } }
	return false
}

fn source_run_wide(runs &[]SourceRun, address u64) bool {
	mut lo := 0
	mut hi := runs.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if runs[mid].address <= address { lo = mid + 1 } else { hi = mid }
	}
	mut i := lo - 1
	for i >= math.max(0, lo - 4) {
		run := runs[i]
		if address - run.address < u64(run.length) && (!run.wide || (address - run.address) & 1 == 0) {
			return run.wide
		}
		i--
	}
	return false
}

fn (mut cache SourceTexts) intern(text &string) int {
	if id := cache.by_text[*text] { return id }
	id := cache.texts.len
	cache.texts << text.clone()
	is_path := if _ := source_path(text) { true } else { false }
	is_function := if _ := function_text(text) { true } else { false }
	cache.kinds << SourceTextKind{is_path, is_function}
	cache.by_text[text.clone()] = id
	return id
}

fn (cache &SourceTexts) text_id(arg SourceArg) ?int {
	if arg.kind != .address { return none }
	id := cache.by_address[arg.value] or { return none }
	if id < 0 { return none }
	return id
}

fn (cache &SourceTexts) path_id(arg SourceArg) ?int {
	id := cache.text_id(arg) or { return none }
	if !cache.kinds[id].path { return none }
	return id
}

fn source_line_of(arg SourceArg) u32 {
	return if arg.kind == .integer && arg.value > 0 && arg.value <= 1000000 {
		u32(arg.value)
	} else {
		u32(0)
	}
}

fn source_read_all(img &image.Image, runs &[]SourceRun, sites &[]SourceSite, mut cache SourceTexts) {
	mut addresses := []u64{}
	for site in sites {
		for arg in site.args { if arg.kind == .address { addresses << arg.value } }
	}
	addresses.sort()
	for i, address in addresses {
		if i > 0 && address == addresses[i - 1] { continue }
		if text := source_read_text(img, address, source_run_wide(runs, address)) {
			cache.by_address[address] = cache.intern(&text)
		} else {
			cache.by_address[address] = -1
		}
	}
}
