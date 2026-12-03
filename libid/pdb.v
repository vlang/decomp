// Native MSF 7 / CodeView reader translated from fd-names/pdb.rs.
// It reads the names, procedure types, parameters and module provenance used by libsig.
module libid

import image
import os

pub struct PdbIdentity {
pub:
	guid        [16]u8
	age         u32
	dbi_age     u32
	has_dbi_age bool
}

pub fn (id &PdbIdentity) matches(guid [16]u8, age u32) bool {
	return id.guid == guid && (if id.has_dbi_age { id.dbi_age } else { id.age }) == age
}

pub struct DebugData implements IClone {
pub:
	address u64
	name    string
}

pub struct PdbFacts {
pub mut:
	identity  PdbIdentity
	functions []DebugName
	data      []DebugData
	modules   DebugModules
	notes     []string
}

struct MsfStream {
	size  int
	start int
	count int
}

struct Msf {
	data &[]u8
mut:
	block_size int
	streams    []MsfStream
	blocks     []u32
	budget     u64
}

struct PdbReader {
	data &[]u8
	end  int
mut:
	pos int
}

fn (mut r PdbReader) integer(n int) !u64 {
	if r.pos < 0 || r.pos > r.end || n < 0 || n > r.end - r.pos || r.end > r.data.len {
		return error('malformed PDB: truncated record')
	}
	mut value := u64(0)
	for i in 0 .. n { value |= u64((*r.data)[r.pos + i]) << (8 * i) }
	r.pos += n
	return value
}

fn (mut r PdbReader) skip(n int) ! {
	if r.pos < 0 || r.pos > r.end || n < 0 || n > r.end - r.pos || r.end > r.data.len {
		return error('malformed PDB: truncated record')
	}
	r.pos += n
}

fn (mut r PdbReader) text() !string {
	start := r.pos
	if start < 0 || start > r.end || r.end > r.data.len { return error('malformed PDB string') }
	for r.pos < r.end && (*r.data)[r.pos] != 0 { r.pos++ }
	if r.pos == r.end { return error('malformed PDB: unterminated string') }
	text_end := valid_utf8_end(r.data, start, r.pos)
	r.pos++
	return (*r.data)[start..text_end].bytestr()
}

fn valid_utf8_end(data &[]u8, start int, end int) int {
	mut at := start
	for at < end {
		c := (*data)[at]
		if c < 0x80 {
			at++
			continue
		}
		n := if c >= 0xc2 && c <= 0xdf {
			2
		} else if c >= 0xe0 && c <= 0xef {
			3
		} else if c >= 0xf0 && c <= 0xf4 {
			4
		} else {
			0
		}
		if n == 0 { break }
		if n > end - at { break }
		second := (*data)[at + 1]
		if (c == 0xe0 && second < 0xa0) || (c == 0xed && second >= 0xa0) || (c == 0xf0 && second < 0x90) || (c == 0xf4 && second >= 0x90) {
			break
		}
		mut valid := true
		for j in 1 .. n {
			if (*data)[at + j] & 0xc0 != 0x80 {
				valid = false
				break
			}
		}
		if !valid { break }
		at += n
	}
	return at
}

fn (mut r PdbReader) numeric() !u64 {
	value := r.integer(2)!
	if value < 0x8000 { return value }
	return match value {
		0x8000 { r.integer(1)! }
		0x8001, 0x8002 { r.integer(2)! }
		0x8003, 0x8004 { r.integer(4)! }
		0x8009, 0x800a { r.integer(8)! }
		else { return error('unsupported CodeView numeric leaf') }
	}
}

fn (mut msf Msf) open() ! {
	magic := 'Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00'.bytes()
	if msf.data.len < 32 || (*msf.data)[..32] != magic { return error('not a PDB (MSF 7.00) file') }
	mut r := PdbReader{ data: msf.data, pos: 32, end: msf.data.len }
	block_size := r.integer(4)!
	_ = r.integer(4)!
	num_blocks := r.integer(4)!
	dir_size := r.integer(4)!
	_ = r.integer(4)!
	block_map := r.integer(4)!
	if block_size !in [u64(512), 1024, 2048, 4096] || num_blocks * block_size > u64(msf.data.len) {
		return error('malformed PDB: superblock')
	}
	if dir_size > u64(msf.data.len) || block_map >= num_blocks {
		return error('malformed PDB: stream directory')
	}
	msf.block_size = int(block_size)
	dir_blocks := (dir_size + block_size - 1) / block_size
	if dir_blocks > block_size / 4 { return error('malformed PDB: stream directory too large') }
	mut directory := []u8{cap: int(dir_size)}
	for i in u64(0) .. dir_blocks {
		index := u64(raw_u32(msf.data, block_map * block_size + i * 4) or { return error('malformed PDB: block map') })
		if index >= num_blocks { return error('malformed PDB: directory block') }
		remaining := int(dir_size) - directory.len
		copy_size := if remaining < int(block_size) { remaining } else { int(block_size) }
		directory << (*msf.data)[int(index * block_size)..int(index * block_size) + copy_size]
	}
	dir := directory
	mut dr := PdbReader{ data: &dir, end: dir.len }
	count := dr.integer(4)!
	if count > dir_size / 4 { return error('malformed PDB: stream count') }
	mut sizes := []int{cap: int(count)}
	for _ in u64(0) .. count {
		size := dr.integer(4)!
		if size != u64(no_name) && size > u64(msf.data.len) {
			return error('malformed PDB: oversized stream')
		}
		sizes << if size == u64(no_name) { 0 } else { int(size) }
	}
	for size in sizes {
		n := (u64(size) + block_size - 1) / block_size
		if n > dir_size / 4 { return error('malformed PDB: stream block count') }
		start := msf.blocks.len
		for _ in u64(0) .. n {
			block := dr.integer(4)!
			if block >= num_blocks { return error('malformed PDB: stream block') }
			msf.blocks << u32(block)
		}
		msf.streams << MsfStream{ size: size, start: start, count: int(n) }
	}
	msf.budget = u64(msf.data.len) * 4
}

fn (mut msf Msf) stream(index int) ![]u8 {
	mut out := []u8{}
	msf.stream_into(index, mut out)!
	return out
}

fn (mut msf Msf) stream_into(index int, mut out []u8) ! {
	if index < 0 || index >= msf.streams.len { return error('PDB stream does not exist') }
	stream := msf.streams[index]
	if stream.size == 0 { return error('PDB stream is empty') }
	if u64(stream.size) > msf.budget { return error('malformed PDB: stream copy budget exhausted') }
	msf.budget -= u64(stream.size)
	for i in stream.start .. stream.start + stream.count {
		at := int(msf.blocks[i]) * msf.block_size
		remaining := stream.size - out.len
		n := if remaining < msf.block_size { remaining } else { msf.block_size }
		out << (*msf.data)[at..at + n]
	}
}

struct PdbRecord {
	kind  u16
	start int
	end   int
}

fn pdb_records(data &[]u8, start int, end int) []PdbRecord {
	mut out := []PdbRecord{}
	mut pos := start
	for pos >= 0 && pos <= end && end <= data.len && end - pos >= 4 {
		len := int((*data)[pos]) | (int((*data)[pos + 1]) << 8)
		if len < 2 || len > end - pos - 2 { break }
		kind := u16((*data)[pos + 2]) | (u16((*data)[pos + 3]) << 8)
		out << PdbRecord{ kind: kind, start: pos + 4, end: pos + 2 + len }
		pos += 2 + len
	}
	return out
}

pub fn pdb_identity(data &[]u8) !PdbIdentity {
	mut msf := Msf{ data: data }
	msf.open()!
	info := msf.stream(1)!
	if info.len < 28 { return error('malformed PDB: information stream') }
	mut guid := [16]u8{}
	for i in 0 .. 16 { guid[i] = info[12 + i] }
	age := raw_u32(&info, 8) or { return error('malformed PDB: information age') }
	if dbi := msf.stream(3) {
		if dbi_age := raw_u32(&dbi, 8) {
			return PdbIdentity{ guid: guid, age: age, dbi_age: dbi_age, has_dbi_age: true }
		}
	}
	return PdbIdentity{ guid: guid, age: age }
}

// read_pdb reads names/types and source-module facts with the image's preferred section RVAs.
pub fn read_pdb(data &[]u8, image_base u64, section_rvas &[]u64) !PdbFacts {
	mut out := PdbFacts{}
	read_pdb_into(data, image_base, section_rvas, mut out)!
	return out
}

// read_image_pdb verifies CodeView identity before returning any naming facts.
pub fn read_image_pdb(img &image.Image, path &string) !PdbFacts {
	cv := img.codeview or { return error('the image has no CodeView record') }
	bytes := os.read_bytes(*path)!
	mut rvas := []u64{cap: img.sections.len}
	for section in img.sections {
		rvas << if section.address >= img.image_base {
			section.address - img.image_base
		} else {
			u64(0)
		}
	}
	facts := read_pdb(&bytes, img.image_base, &rvas)!
	if !facts.identity.matches(cv.guid, cv.age) {
		return error('${*path}: not the PDB of the image (GUID or age differ)')
	}
	return facts
}

fn section_va(base u64, rvas &[]u64, segment u16, offset u32) ?u64 {
	if segment == 0 || int(segment) > rvas.len { return none }
	rva := (*rvas)[int(segment) - 1]
	if rva > ~u64(0) - base || u64(offset) > ~u64(0) - base - rva { return none }
	return base + rva + u64(offset)
}

fn read_pdb_into(data &[]u8, base u64, fallback_rvas &[]u64, mut out PdbFacts) ! {
	mut msf := Msf{ data: data }
	msf.open()!
	info := msf.stream(1)!
	if info.len < 28 { return error('malformed PDB: information stream') }
	mut guid := [16]u8{}
	for i in 0 .. 16 { guid[i] = info[12 + i] }
	age := raw_u32(&info, 8) or { return error('malformed PDB: information age') }
	dbi := msf.stream(3)!
	if dbi.len < 64 { return error('malformed PDB: DBI header') }
	dbi_age := raw_u32(&dbi, 8) or { return error('malformed PDB: DBI age') }
	out.identity = PdbIdentity{ guid: guid, age: age, dbi_age: dbi_age, has_dbi_age: true }
	mut dr := PdbReader{ data: &dbi, pos: 20, end: dbi.len }
	symbol_stream := int(dr.integer(2)!)
	dr.skip(2)!
	module_size := int(dr.integer(4)!)
	contrib_size := int(dr.integer(4)!)
	section_map := dr.integer(4)!
	sources := dr.integer(4)!
	type_servers := dr.integer(4)!
	_ = dr.integer(4)!
	optional_size := dr.integer(4)!
	ec := dr.integer(4)!
	optional_at := u64(64) + u64(module_size) + u64(contrib_size) + section_map + sources + type_servers + ec
	if module_size < 0 || u64(module_size) > u64(dbi.len - 64) || optional_at > u64(dbi.len) || optional_size > u64(dbi.len) - optional_at {
		return error('malformed PDB: DBI substream sizes')
	}
	mut rvas := (*fallback_rvas).clone()
	if optional_size >= 10 {
		mut optional := PdbReader{ data: &dbi, pos: int(optional_at) + 8, end: int(optional_at + optional_size) }
		omap := int(optional.integer(2)!)
		if omap != 65535 {
			if _ := msf.stream(omap) {
				return error('the PDB maps addresses through OMAP tables, which are not read')
			}
		}
		if optional_size >= 12 {
			header_stream := int(optional.integer(2)!)
			if header_stream != 65535 {
				if headers := msf.stream(header_stream) {
					rvas = []u64{}
					for i in 0 .. headers.len / 40 {
						rvas << u64(raw_u32(&headers, u64(i * 40 + 12)) or { 0 })
					}
				}
			}
		}
	}
	if rvas == *fallback_rvas {
		out.notes << 'the image section RVAs are used when no PDB section headers stream is available'
	}
	tpi := read_pdb_types(msf.stream(2) or { []u8{} })
	ipi := read_pdb_types(msf.stream(4) or { []u8{} })
	if symbols := msf.stream(symbol_stream) {
		read_public_symbols(&symbols, base, &rvas, mut out)
	} else {
		out.notes << 'the PDB has no symbol record stream'
	}
	mut procs := []DebugName{}
	mut modules := []DebugModule{}
	mut cursor := 64
	module_end := 64 + module_size
	for cursor <= module_end && module_end - cursor >= 64 {
		mut module_reader := PdbReader{ data: &dbi, pos: cursor + 34, end: module_end }
		stream := int(module_reader.integer(2)!)
		sym_bytes := module_reader.integer(4)!
		module_reader.pos = cursor + 64
		name := module_reader.text()!
		object := module_reader.text()!
		cursor = (module_reader.pos + 3) & ~3
		mut compiler := [4]u16{}
		mut has_compiler := false
		if stream != 65535 {
			if symbols := msf.stream(stream) {
				end := if sym_bytes < u64(symbols.len) { int(sym_bytes) } else { symbols.len }
				if end >= 4 {
					for record in pdb_records(&symbols, 4, end) {
						if record.kind != 0x113c || record.end - record.start < 22 { continue }
						mut cr := PdbReader{ data: &symbols, pos: record.start + 14, end: record.end }
						for i in 0 .. 4 { compiler[i] = u16(cr.integer(2)!) }
						has_compiler = true
						break
					}
					read_module_symbols(&symbols, end, base, &rvas, &tpi, &ipi, (u16(dbi[58]) | (u16(dbi[59]) << 8)), mut procs, mut out.data)
				}
			} else {
				out.notes << 'module symbol stream ${stream} could not be read'
			}
		}
		modules << DebugModule{ name: name, object: object, compiler: compiler, has_compiler: has_compiler }
	}
	mut contributions := []Contribution{}
	contrib_start := 64 + module_size
	if contrib_size < 0 || contrib_size > dbi.len - contrib_start {
		return error('malformed PDB: section contributions')
	}
	if contrib_size >= 4 {
		mut cr := PdbReader{ data: &dbi, pos: contrib_start, end: contrib_start + contrib_size }
		v := cr.integer(4)!
		stride := if v == 0xf13151e4 { 32 } else { 28 }
		for cr.end - cr.pos >= stride {
			start := cr.pos
			segment := u16(cr.integer(2)!)
			_ = cr.integer(2)!
			offset := u32(cr.integer(4)!)
			size := cr.integer(4)!
			flags := cr.integer(4)!
			module_index := int(cr.integer(2)!)
			cr.pos = start + stride
			if flags & 0x20 == 0 || size == 0 || module_index >= modules.len { continue }
			va := section_va(base, &rvas, segment, offset) or { continue }
			contributions << Contribution{ address: va, size: size, module_index: module_index }
		}
	}
	contributions.sort(a.address < b.address)
	out.modules = DebugModules{ modules: modules, contributions: contributions }
	merge_pdb_functions(&procs, mut out.functions)
	out.functions.sort_with_compare(debug_name_compare)
	out.data.sort(a.address < b.address)
}

fn debug_name_compare(a &DebugName, b &DebugName) int {
	if a.address != b.address { return if a.address < b.address { -1 } else { 1 } }
	return if a.name < b.name {
		-1
	} else if a.name > b.name {
		1
	} else {
		0
	}
}

fn read_public_symbols(data &[]u8, base u64, rvas &[]u64, mut out PdbFacts) {
	for record in pdb_records(data, 0, data.len) {
		if record.kind !in [u16(0x110e), 0x110c, 0x110d] { continue }
		mut r := PdbReader{ data: data, pos: record.start, end: record.end }
		flags := r.integer(4) or { continue }
		offset := u32(r.integer(4) or { continue })
		segment := u16(r.integer(2) or { continue })
		name := r.text() or { continue }
		va := section_va(base, rvas, segment, offset) or { continue }
		if record.kind == 0x110e && flags & 3 != 0 {
			out.functions << DebugName{ address: va, name: name }
		} else {
			out.data << DebugData{ address: va, name: name }
		}
	}
}

fn merge_pdb_functions(procedures &[]DebugName, mut functions []DebugName) {
	mut by_address := map[u64][]int{}
	for i in 0 .. functions.len { by_address[functions[i].address] << i }
	for proc in procedures {
		if proc.address in by_address {
			indices := by_address[proc.address].clone()
			for i in indices {
				functions[i].size = proc.size
				functions[i].params = proc.params.clone()
				functions[i].params_known = proc.params_known
				functions[i].return_type = proc.return_type.clone()
				functions[i].result_type = proc.result_type.clone()
				functions[i].normal_calling_convention = proc.normal_calling_convention
				functions[i].locals = proc.locals.clone()
				functions[i].frame_base = proc.frame_base.clone()
				functions[i].variadic = proc.variadic
			}
		} else {
			by_address[proc.address] = [functions.len]
			functions << proc.clone()
		}
	}
}
