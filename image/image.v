// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// Native V translation of the fd-image data model and checked address-space reader.
module image

import os

pub enum Format {
	elf
	pe
	macho
	raw
	ihex
	srec
	extension
}

pub enum Arch {
	x86_64
	aarch64
}

pub enum Abi {
	sysv
	win64
	darwin
	aapcs64
	darwin_arm64
	windows_arm64
}

pub enum SectionKind {
	code
	readonly
	data
	bss
	other
}

pub enum SymbolKind {
	function
	object
	other
}

pub struct Mapping {
pub:
	va          u64
	size        u64
	file_offset u64
	file_size   u64
	readable    bool
	writable    bool
	executable  bool
	relro       bool
}

pub struct FileSpan {
pub:
	offset int
	size   int
}

pub struct Section {
pub:
	name        string
	segment     string
	address     u64
	size        u64
	file_offset u64
	file_size   u64
	readable    bool
	writable    bool
	executable  bool
	kind        SectionKind
	flags       u64
}

pub struct Symbol {
pub:
	name    string
	address u64
	size    u64
	kind    SymbolKind
	binding string
}

pub struct Import {
pub:
	name    string
	library string
	version string
	slot    u64
	ordinal u32
	weak    bool
	delayed bool
	addend  i64
pub mut:
	stub u64
}

pub struct Export {
pub:
	name      string
	address   u64
	ordinal   u32
	forwarder string
}

pub struct FunctionHint {
pub mut:
	address         u64
	size            u64
	name            string
	source          string
	unwind_record   u64
	handler         bool
	lsda            bool
	chained         bool
	chain_parent    u64
	frame_at_start  bool
	prologue_offset u32
	frame_depth     i32 = i32(-2147483648)
}

pub struct EntryPoint {
pub:
	address u64
	kind    string
}

pub struct PointerSlot {
pub:
	slot   u64
	target u64
	ifunc  bool
}

// Image owns its bytes and metadata. Pass &Image to borrow it between pipeline stages.
pub struct Image {
pub mut:
	data []u8
	// Text containers and extension loaders retain their original file bytes
	// separately from the decoded, compact backing store used by mappings.
	source_data     []u8
	has_source_data bool
	format          Format
	loader_name     string
	arch            Arch
	abi             Abi
	image_base      u64
	entry           u64
	entry_present   bool
	mappings        []Mapping
	sections        []Section
	symbols         []Symbol
	imports         []Import
	// An import may have more than one callable PLT entry. Keys are entry VAs;
	// values are its loader slot, independent of import table sorting.
	import_stubs       map[u64]u64
	exports            []Export
	functions          []FunctionHint
	entries            []EntryPoint
	pointers           []PointerSlot
	relocations        []Relocation
	warnings           []string
	libraries          []string
	debug_file         string
	build_id           string
	codeview           ?CodeView
	funclets           []Funclet
	exception_handlers []ExceptionHandler
	toolchain          Toolchain
	security_cookie    u64
	guard_slots        []u64
	tls                ?Tls
mut:
	tables_sorted bool
	arm64_unwinds map[u64]Arm64UnwindRecord
}

// CodeView identity binds a PDB's GUID and linker age to this image.
pub struct CodeView implements IClone {
pub:
	guid [16]u8
	age  u32
	path string
}

// open reads a stable, private copy of a file. No code from the image is executed.
pub fn open(path string) !Image {
	data := os.read_bytes(path)!
	return parse(data)
}

// source_bytes is the binary identity used by projects. Decoded firmware bytes
// must not be confused with the file the analyst opened.
pub fn (img &Image) source_bytes() []u8 {
	if img.has_source_data { return img.source_data.clone() }
	return img.data.clone()
}

pub fn (img &Image) source_size() int {
	return if img.has_source_data { img.source_data.len } else { img.data.len }
}

// parse takes ownership of data. Invalid required headers are errors; optional
// malformed metadata is recorded in warnings and does not invalidate the image.
pub fn parse(data []u8) !Image {
	if data.len < 4 { return error('file is too small for an executable header') }
	magic := read32(&data, 0)!
	mut img := Image{ data: data }
	match magic {
		0x464c457f { load_elf(mut img)! }
		0xfeedfacf, 0xbebafeca, 0xbfbafeca { load_macho(mut img)! }
		else {
			if magic & 0xffff == 0x5a4d {
				load_pe(mut img)!
			} else {
				return error('unsupported executable format (expected ELF64, PE32+, or Mach-O64)')
			}
		}
	}
	img.finish()!
	img.toolchain = identify_toolchain(&img)
	return img
}

fn (mut img Image) finish() ! {
	img.mappings.sort(a.va < b.va)
	mut previous_end := u64(0)
	for mapping in img.mappings {
		if mapping.size > ~u64(0) - mapping.va { return error('virtual address range overflows') }
		if mapping.file_size > mapping.size {
			return error('mapping file size exceeds memory size')
		}
		check_range(&img.data, mapping.file_offset, mapping.file_size)!
		if mapping.va < previous_end { return error('overlapping executable mappings') }
		previous_end = mapping.va + mapping.size
	}
	img.functions.sort(a.address < b.address)
	img.symbols.sort(a.address < b.address)
	img.pointers.sort(a.slot < b.slot)
	img.relocations.sort_with_compare(relocation_order)
	img.imports.sort(a.slot < b.slot)
	img.tables_sorted = true
}

pub fn (img &Image) mapping_at(va u64) ?Mapping {
	// Tables are usually sorted, but loaders query them while still being built.
	for m in img.mappings {
		if va >= m.va && va - m.va < m.size { return m }
	}
	return none
}

pub fn (img &Image) is_executable(va u64) bool {
	m := img.mapping_at(va) or { return false }
	if !m.executable { return false }
	if img.format != .macho || img.sections.len == 0 { return true }
	// Mach-O maps constants and unwind records in the same segment as code.
	for i in 0 .. img.sections.len {
		section := &img.sections[i]
		if section.executable && va >= section.address && va - section.address < section.size {
			return true
		}
	}
	return false
}

pub fn (img &Image) import_index(target u64, slot u64) ?int {
	resolved := if target != 0 { img.import_stubs[target] or { slot } } else { slot }
	for index in 0 .. img.imports.len {
		imported := &img.imports[index]
		if (resolved != 0 && imported.slot == resolved) || (target != 0 && imported.stub == target) {
			return index
		}
	}
	return none
}

pub fn (img &Image) function_symbol_index(address u64) ?int {
	mut lo := 0
	if img.tables_sorted {
		mut hi := img.symbols.len
		for lo < hi {
			mid := lo + (hi - lo) / 2
			if img.symbols[mid].address < address { lo = mid + 1 } else { hi = mid }
		}
	}
	for i in lo .. img.symbols.len {
		symbol := &img.symbols[i]
		if img.tables_sorted && symbol.address != address { break }
		if symbol.address == address && symbol.kind == .function { return i }
	}
	return none
}

pub fn (img &Image) file_offset(va u64) ?u64 {
	m := img.mapping_at(va)?
	delta := va - m.va
	if delta >= m.file_size || m.file_offset > ~u64(0) - delta { return none }
	off := m.file_offset + delta
	if off >= u64(img.data.len) { return none }
	return off
}

pub fn (img &Image) va_to_file_offset(va u64) ?u64 { return img.file_offset(va) }

pub fn (img &Image) file_offset_to_va(off u64) ?u64 {
	for m in img.mappings {
		if off >= m.file_offset && off - m.file_offset < m.file_size {
			return m.va + off - m.file_offset
		}
	}
	return none
}

// file_span gives offsets into img.data; the caller can borrow that slice directly.
pub fn (img &Image) file_span(va u64) ?FileSpan {
	m := img.mapping_at(va)?
	off := img.file_offset(va)?
	len := min_u64(m.file_size - (va - m.va), u64(img.data.len) - off)
	if len == 0 { return none }
	return FileSpan{ offset: int(off), size: int(len) }
}

pub fn (img &Image) bytes_from(va u64) ?[]u8 {
	span := img.file_span(va)?
	return img.data[span.offset..span.offset + span.size].clone()
}

// bytes_at distinguishes unmapped/truncated ranges from mapped zero-fill. It
// returns an independent owned buffer; file_span is the allocation-free API.
pub fn (img &Image) bytes_at(va u64, size u64) ![]u8 {
	if size > u64(0x7fffffff) || size > ~u64(0) - va { return error('read size overflows') }
	mut bytes := []u8{len: int(size)}
	mut copied := u64(0)
	for copied < size {
		address := va + copied
		m := img.mapping_at(address) or { return error('unmapped address 0x${address:x}') }
		delta := address - m.va
		n := min_u64(size - copied, m.size - delta)
		if delta < m.file_size {
			nfile := min_u64(n, m.file_size - delta)
			off := checked_add(m.file_offset, delta)!
			check_range(&img.data, off, nfile)!
			for j in u64(0) .. nfile { bytes[int(copied + j)] = img.data[int(off + j)] }
		}
		copied += n
	}
	return bytes
}

pub fn (img &Image) read_u8(va u64) ?u8 {
	m := img.mapping_at(va)?
	delta := va - m.va
	if delta >= m.file_size { return u8(0) }
	off := img.file_offset(va)?
	return img.data[int(off)]
}

pub fn (img &Image) read_u16(va u64) ?u16 {
	return u16(img.read_scalar(va, 2)?)
}

pub fn (img &Image) read_u32(va u64) ?u32 {
	return u32(img.read_scalar(va, 4)?)
}

pub fn (img &Image) read_u64(va u64) ?u64 { return img.read_scalar(va, 8) }

fn (img &Image) read_scalar(va u64, size int) ?u64 {
	if u64(size) > ~u64(0) - va { return none }
	mut value := u64(0)
	for i in 0 .. size { value |= u64(img.read_u8(va + u64(i))?) << (i * 8) }
	return value
}

pub fn (img &Image) read_pointer(va u64) ?u64 {
	if img.tables_sorted {
		mut lo := 0
		mut hi := img.imports.len
		for lo < hi {
			mid := lo + (hi - lo) / 2
			if img.imports[mid].slot < va { lo = mid + 1 } else { hi = mid }
		}
		if lo < img.imports.len && img.imports[lo].slot == va { return none }
		lo = 0
		hi = img.pointers.len
		for lo < hi {
			mid := lo + (hi - lo) / 2
			if img.pointers[mid].slot < va { lo = mid + 1 } else { hi = mid }
		}
		if lo < img.pointers.len && img.pointers[lo].slot == va {
			if img.pointers[lo].ifunc { return none }
			return img.pointers[lo].target
		}
		return img.read_u64(va)
	}

	for imp in img.imports { if imp.slot == va { return none } }
	for pointer in img.pointers {
		if pointer.slot == va {
			if pointer.ifunc { return none }
			return pointer.target
		}
	}
	return img.read_u64(va)
}

pub fn (img &Image) string_at(va u64, limit int) ?string {
	span := img.file_span(va)?
	return cstring(&img.data, u64(span.offset), u64(min_int(span.size, limit))) or { return none }
}

fn (mut img Image) add_function(address u64, size u64, name string, source string) {
	if !img.is_executable(address) { return }
	img.functions << FunctionHint{ address: address, size: size, name: name, source: source }
}

fn (mut img Image) add_entry(address u64, kind string) {
	if address == 0 { return }
	img.entries << EntryPoint{ address: address, kind: kind.clone() }
	img.add_function(address, 0, '', kind)
}

fn min_u64(a u64, b u64) u64 { return if a < b { a } else { b } }

fn min_int(a int, b int) int { return if a < b { a } else { b } }

fn checked_add(a u64, b u64) !u64 {
	if a > ~u64(0) - b { return error('integer overflow in executable metadata') }
	return a + b
}

fn check_range(data &[]u8, off u64, size u64) ! {
	if off > u64(data.len) || size > u64(data.len) - off {
		return error('truncated executable metadata at file offset 0x${off:x}')
	}
}

fn read16(data &[]u8, off u64) !u16 {
	check_range(data, off, 2)!
	i := int(off)
	return u16(data[i]) | u16(data[i + 1]) << 8
}

fn read32(data &[]u8, off u64) !u32 {
	check_range(data, off, 4)!
	i := int(off)
	return u32(data[i]) | u32(data[i + 1]) << 8 | u32(data[i + 2]) << 16 | u32(data[i + 3]) << 24
}

fn read64(data &[]u8, off u64) !u64 {
	check_range(data, off, 8)!
	return u64(read32(data, off)!) | u64(read32(data, off + 4)!) << 32
}

fn read_be32(data &[]u8, off u64) !u32 {
	value := read32(data, off)!
	return (value >> 24) | ((value >> 8) & 0xff00) | ((value << 8) & 0xff0000) | value << 24
}

fn read_be64(data &[]u8, off u64) !u64 {
	return u64(read_be32(data, off)!) << 32 | u64(read_be32(data, off + 4)!)
}

fn cstring(data &[]u8, off u64, limit u64) !string {
	check_range(data, off, 0)!
	end := off + min_u64(limit, u64(data.len) - off)
	mut i := off
	for i < end {
		if data[int(i)] == 0 { return data[int(off)..int(i)].bytestr() }
		i++
	}
	return error('unterminated string at file offset 0x${off:x}')
}

fn fixed_string(data &[]u8, off u64, size u64) !string {
	check_range(data, off, size)!
	mut n := u64(0)
	for n < size && data[int(off + n)] != 0 { n++ }
	return data[int(off)..int(off + n)].bytestr()
}

fn uleb(data &[]u8, mut cursor Cursor, end u64) !u64 {
	mut result := u64(0)
	for shift := 0; shift < 70; shift += 7 {
		if cursor.pos >= end || cursor.pos >= u64(data.len) { return error('truncated ULEB128') }
		byte := data[int(cursor.pos)]
		cursor.pos++
		if shift == 63 && byte & 0x7e != 0 { return error('ULEB128 overflow') }
		result |= u64(byte & 0x7f) << shift
		if byte & 0x80 == 0 { return result }
	}
	return error('ULEB128 overflow')
}

fn sleb(data &[]u8, mut cursor Cursor, end u64) !i64 {
	mut result := u64(0)
	for shift := 0; shift < 70; shift += 7 {
		if cursor.pos >= end || cursor.pos >= u64(data.len) { return error('truncated SLEB128') }
		byte := data[int(cursor.pos)]
		cursor.pos++
		if shift == 63 && byte & 0x7f !in [u8(0), 0x7f] { return error('SLEB128 overflow') }
		result |= u64(byte & 0x7f) << shift
		if byte & 0x80 == 0 {
			if shift < 57 && byte & 0x40 != 0 { result |= ~u64(0) << (shift + 7) }
			return i64(result)
		}
	}
	return error('SLEB128 overflow')
}

struct Cursor {
mut:
	pos u64
}

// TLS metadata describes the template; it is never allocated or executed here.
pub struct Tls {
pub:
	template_address u64
	template_size    u64
	memory_size      u64
	alignment        u64
	index_address    u64
}
