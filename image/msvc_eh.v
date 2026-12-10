// MSVC FH3, compressed FH4, and SEH metadata from fd-image/msvc_eh.rs.
module image

pub enum HandlerKind {
	cxx_fh3
	cxx_fh4
	seh
}

pub enum FuncletKind {
	catch_block
	unwind
	seh_finally
	seh_filter
}

pub struct Funclet {
pub:
	address u64
	parent  u64
	kind    FuncletKind
}

pub struct ExceptionHandler {
pub:
	address   u64
	kind      HandlerKind
	functions u32
}

struct HandlerRecord {
	start   u64
	handler u64
	data    u64
}

struct EhCursor {
mut:
	address u64
}

struct EhReader {
mut:
	budget u64
}

fn (mut r EhReader) spend() ! {
	if r.budget == 0 { return error('MSVC exception metadata exceeds read budget') }
	r.budget--
}

fn (mut r EhReader) u32(img &Image, address u64) !u32 {
	r.spend()!
	return img.read_u32(address) or { return error('truncated MSVC exception metadata') }
}

fn (mut r EhReader) u8(img &Image, address u64) !u8 {
	r.spend()!
	return img.read_u8(address) or { return error('truncated MSVC exception metadata') }
}

fn (r &EhReader) code(img &Image, rva u32) !u64 {
	va := checked_add(img.image_base, u64(rva))!
	if !img.is_executable(va) { return error('MSVC handler address is not executable') }
	return va
}

fn (r &EhReader) table(img &Image, rva u32) !u64 {
	va := checked_add(img.image_base, u64(rva))!
	mapping := img.mapping_at(va) or { return error('MSVC table is unmapped') }
	if !mapping.readable || mapping.writable || mapping.executable {
		return error('MSVC table is not read-only data')
	}
	_ = img.file_span(va) or { return error('MSVC table has no file bytes') }
	return va
}

fn (mut r EhReader) compressed(img &Image, mut cursor EhCursor) !u32 {
	lengths := [u8(1), 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 5]!
	first := r.u8(img, cursor.address)!
	len := lengths[first & 15]
	mut value := u32(0)
	if len == 5 {
		value = r.u32(img, checked_add(cursor.address, 1)!)!
	} else {
		for i in u8(0) .. len {
			value |= u32(img.read_u8(checked_add(cursor.address, u64(i))!) or { return error('truncated compressed MSVC integer') }) << (8 * i)
		}
		value >>= len
	}
	cursor.address = checked_add(cursor.address, u64(len))!
	return value
}

fn (mut r EhReader) integer(img &Image, mut cursor EhCursor) !u32 {
	value := r.u32(img, cursor.address)!
	cursor.address = checked_add(cursor.address, 4)!
	return value
}

fn (mut r EhReader) count(img &Image, mut cursor EhCursor) !u32 {
	value := r.compressed(img, mut cursor)!
	if value > 65536 { return error('MSVC table count exceeds limit') }
	return value
}

fn (mut r EhReader) parse(img &Image, kind HandlerKind, record &HandlerRecord, mut found []Funclet) ! {
	match kind {
		.cxx_fh3 { r.fh3(img, r.table(img, r.u32(img, record.data)!)!, record.start, mut found)! }
		.cxx_fh4 { r.fh4(img, r.table(img, r.u32(img, record.data)!)!, record.start, mut found)! }
		.seh { r.scopes(img, record.data, record.start, mut found)! }
	}
}

fn (mut r EhReader) fh3(img &Image, info u64, parent u64, mut found []Funclet) ! {
	magic := r.u32(img, info)!
	if magic < 0x19930520 || magic > 0x19930522 { return error('not MSVC FH3 metadata') }
	states := r.u32(img, checked_add(info, 4)!)!
	unwind_map := r.u32(img, checked_add(info, 8)!)!
	tries := r.u32(img, checked_add(info, 12)!)!
	try_map := r.u32(img, checked_add(info, 16)!)!
	if states > 65536 || tries > 65536 { return error('MSVC FH3 table count exceeds limit') }
	if states > 0 {
		table := r.table(img, unwind_map)!
		for i in u64(0) .. u64(states) {
			action := r.u32(img, checked_add(table, 8 * i + 4)!)!
			if action != 0 {
				found << Funclet{ address: r.code(img, action)!, parent: parent, kind: .unwind }
			}
		}
	}
	if tries > 0 {
		table := r.table(img, try_map)!
		for i in u64(0) .. u64(tries) {
			entry := checked_add(table, 20 * i)!
			count := r.u32(img, checked_add(entry, 12)!)!
			array := r.table(img, r.u32(img, checked_add(entry, 16)!)!)!
			if count > 65536 { return error('MSVC FH3 catch count exceeds limit') }
			for k in u64(0) .. u64(count) {
				found << Funclet{ address: r.code(img, r.u32(img, checked_add(array, 20 * k + 12)!)!)!, parent: parent, kind: .catch_block }
			}
		}
	}
}

fn (mut r EhReader) fh4(img &Image, info u64, parent u64, mut found []Funclet) ! {
	header := r.u8(img, info)!
	if header & 0x80 != 0 { return error('invalid MSVC FH4 header') }
	mut cursor := EhCursor{ address: checked_add(info, 1)! }
	if header & 4 != 0 { _ = r.compressed(img, mut cursor)! }
	unwind_map := if header & 8 != 0 { r.integer(img, mut cursor)! } else { u32(0) }
	try_map := if header & 16 != 0 { r.integer(img, mut cursor)! } else { u32(0) }
	ip_map := r.integer(img, mut cursor)!
	if header & 1 != 0 { _ = r.compressed(img, mut cursor)! }
	mut states := u32(0)
	if header & 8 != 0 {
		mut at := EhCursor{ address: r.table(img, unwind_map)! }
		states = r.count(img, mut at)!
		for _ in u32(0) .. states {
			next_type := r.compressed(img, mut at)!
			match next_type & 3 {
				1, 2 {
					_ = r.code(img, r.integer(img, mut at)!)!
					_ = r.compressed(img, mut at)!
				}
				3 {
					found << Funclet{ address: r.code(img, r.integer(img, mut at)!)!, parent: parent, kind: .unwind }
				}
				else {}
			}
		}
	}
	if header & 16 != 0 {
		mut at := EhCursor{ address: r.table(img, try_map)! }
		count := r.count(img, mut at)!
		for _ in u32(0) .. count {
			for _ in 0 .. 3 { _ = r.compressed(img, mut at)! }
			mut handlers := EhCursor{ address: r.table(img, r.integer(img, mut at)!)! }
			n := r.count(img, mut handlers)!
			for _ in u32(0) .. n { r.fh4_handler(img, mut handlers, parent, mut found)! }
		}
	}
	if header & 2 != 0 {
		mut at := EhCursor{ address: r.table(img, ip_map)! }
		count := r.count(img, mut at)!
		for _ in u32(0) .. count {
			_ = r.code(img, r.integer(img, mut at)!)!
			r.ip_to_state(img, r.integer(img, mut at)!, states, header & 8 != 0)!
		}
	} else {
		r.ip_to_state(img, ip_map, states, header & 8 != 0)!
	}
}

fn (mut r EhReader) ip_to_state(img &Image, rva u32, states u32, check_states bool) ! {
	mut cursor := EhCursor{ address: r.table(img, rva)! }
	count := r.count(img, mut cursor)!
	for _ in u32(0) .. count {
		_ = r.compressed(img, mut cursor)!
		state := r.compressed(img, mut cursor)!
		if check_states && state > states { return error('MSVC FH4 state exceeds unwind map') }
	}
}

fn (mut r EhReader) fh4_handler(img &Image, mut cursor EhCursor, parent u64, mut found []Funclet) ! {
	header := r.u8(img, cursor.address)!
	cursor.address = checked_add(cursor.address, 1)!
	continuations := (header >> 4) & 3
	if header & 0xc0 != 0 || continuations == 3 { return error('invalid MSVC FH4 catch header') }
	if header & 1 != 0 { _ = r.compressed(img, mut cursor)! }
	if header & 2 != 0 { _ = r.integer(img, mut cursor)! }
	if header & 4 != 0 { _ = r.compressed(img, mut cursor)! }
	found << Funclet{ address: r.code(img, r.integer(img, mut cursor)!)!, parent: parent, kind: .catch_block }
	for _ in u8(0) .. continuations {
		if header & 8 != 0 {
			_ = r.code(img, r.integer(img, mut cursor)!)!
		} else {
			_ = r.compressed(img, mut cursor)!
		}
	}
}

fn (mut r EhReader) scopes(img &Image, data u64, parent u64, mut found []Funclet) ! {
	count := r.u32(img, data)!
	if count == 0 || count > 65536 { return error('invalid SEH scope count') }
	for i in u64(0) .. u64(count) {
		entry := checked_add(data, 4 + 16 * i)!
		begin := r.u32(img, entry)!
		end := r.u32(img, checked_add(entry, 4)!)!
		handler := r.u32(img, checked_add(entry, 8)!)!
		target := r.u32(img, checked_add(entry, 12)!)!
		if begin >= end { return error('invalid SEH scope range') }
		_ = r.code(img, begin)!
		_ = r.code(img, end - 1)!
		if handler == 1 {
			if target == 0 { return error('invalid SEH constant handler') }
			_ = r.code(img, target)!
		} else if target == 0 {
			found << Funclet{ address: r.code(img, handler)!, parent: parent, kind: .seh_finally }
		} else {
			_ = r.code(img, target)!
			found << Funclet{ address: r.code(img, handler)!, parent: parent, kind: .seh_filter }
		}
	}
}

fn handler_record_compare(a &HandlerRecord, b &HandlerRecord) int {
	if a.handler != b.handler { return if a.handler < b.handler { -1 } else { 1 } }
	return if a.start < b.start {
		-1
	} else if a.start > b.start {
		1
	} else {
		0
	}
}

fn funclet_compare(a &Funclet, b &Funclet) int {
	if a.address != b.address { return if a.address < b.address { -1 } else { 1 } }
	if a.parent != b.parent { return if a.parent < b.parent { -1 } else { 1 } }
	return int(a.kind) - int(b.kind)
}

fn analyze_msvc_eh(mut img Image, records &[]HandlerRecord) {
	mut handlers := []ExceptionHandler{}
	mut funclets := []Funclet{}
	collect_msvc_eh(&img, records, mut handlers, mut funclets)
	img.exception_handlers = handlers
	img.funclets = funclets
	for funclet in img.funclets { img.add_function(funclet.address, 0, '', 'funclet') }
}

// ARM64 catch funclets can point at exactly the same FH3 FuncInfo as their
// owning function. Parse it once and exclude references from those funclets
// when assigning the parent. Other records in the handler group stay separate.
fn (mut r EhReader) arm64_fh3_group(img &Image, records &[]HandlerRecord, mut found []Funclet) ! {
	mut owners := map[u32][]u64{}
	mut tables := []u32{}
	for record in records {
		rva := r.u32(img, record.data)!
		if rva !in owners { tables << rva }
		owners[rva] << record.start
	}
	for rva in tables {
		info := r.table(img, rva)!
		mut entries := []Funclet{}
		r.fh3(img, info, 0, mut entries)!
		mut children := map[u64]bool{}
		for entry in entries {
			if entry.address & 3 != 0 { return error('unaligned ARM64 FH3 funclet') }
			children[entry.address] = true
		}
		for parent in owners[rva] {
			if parent in children { continue }
			for entry in entries {
				r.spend()!
				found << Funclet{ address: entry.address, parent: parent, kind: entry.kind }
			}
		}
	}
}

fn (mut r EhReader) handler_group(img &Image, kind HandlerKind, records &[]HandlerRecord, mut found []Funclet) ! {
	if img.arch == .aarch64 && kind == .cxx_fh3 {
		r.arm64_fh3_group(img, records, mut found)!
		return
	}
	for record in records { r.parse(img, kind, record, mut found)! }
	if img.arch == .aarch64 && found.any(it.address & 3 != 0) {
		return error('unaligned ARM64 exception funclet')
	}
}

fn collect_msvc_eh(img &Image, records &[]HandlerRecord, mut handlers []ExceptionHandler, mut funclets []Funclet) {
	mut sorted := (*records).clone()
	sorted.sort_with_compare(handler_record_compare)
	ordered := sorted
	mut reader := EhReader{ budget: u64(img.data.len) * 4 + 4096 }
	kinds := if img.arch == .aarch64 {
		[HandlerKind.cxx_fh3, .seh]
	} else {
		[HandlerKind.cxx_fh3, .cxx_fh4, .seh]
	}
	mut at := 0
	for at < ordered.len {
		mut end := at + 1
		for end < ordered.len && ordered[end].handler == ordered[at].handler { end++ }
		group := ordered[at..end].clone()
		for kind in kinds {
			mut found := []Funclet{}
			reader.handler_group(img, kind, &group, mut found) or { continue }
			handlers << ExceptionHandler{ address: ordered[at].handler, kind: kind, functions: u32(end - at) }
			funclets << found
			break
		}
		at = end
	}
	funclets.sort_with_compare(funclet_compare)
	mut unique := []Funclet{cap: funclets.len}
	for funclet in funclets { if unique.len == 0 || unique.last() != funclet { unique << funclet } }
	funclets.clear()
	funclets << unique
}
