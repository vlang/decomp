// Checked thin/fat Mach-O loader for x86-64 and ARM64.
module image

struct MachIndirect {
	address u64
	size    u64
	kind    u32
	first   u32
	stride  u32
}

fn macho_fat_table(file &[]u8, magic u32) !(u64, u64) {
	if magic !in [u32(0xbebafeca), 0xbfbafeca] { return error('unsupported Mach-O magic') }
	count := u64(read_be32(file, 4)!)
	stride := if magic == 0xbfbafeca { u64(32) } else { u64(20) }
	if count > (u64(file.len) - 8) / stride { return error('truncated Mach-O fat header') }
	return count, stride
}

fn macho_fat_slice(file &[]u8, p u64, stride u64) !FileSpan {
	off := if stride == 32 { read_be64(file, p + 8)! } else { u64(read_be32(file, p + 8)!) }
	size := if stride == 32 { read_be64(file, p + 16)! } else { u64(read_be32(file, p + 12)!) }
	check_range(file, off, size)!
	return FileSpan{ offset: int(off), size: int(size) }
}

fn macho_slice(img &Image) !FileSpan {
	magic := read32(&img.data, 0)!
	if magic == 0xfeedfacf { return FileSpan{ size: img.data.len } }
	count, stride := macho_fat_table(&img.data, magic)!
	for i in u64(0) .. count {
		p := 8 + i * stride
		cpu := read_be32(&img.data, p)!
		if cpu in [u32(0x0100000c), 0x01000007] { return macho_fat_slice(&img.data, p, stride) }
	}
	return error('Mach-O fat file has no supported ARM64 or x86-64 slice')
}

fn load_macho(mut img Image) ! {
	slice := macho_slice(&img)!
	if slice.size < 32 { return error('truncated Mach-O slice header') }
	base := u64(slice.offset)
	check_range(&img.data, base, 32)!
	if read32(&img.data, base)! != 0xfeedfacf {
		return error('fat slice is not little-endian Mach-O64')
	}
	cpu := read32(&img.data, base + 4)!
	if cpu !in [u32(0x0100000c), 0x01000007] { return error('unsupported Mach-O CPU') }
	filetype := read32(&img.data, base + 12)!
	if filetype !in [u32(2), 6, 7, 8] {
		return error('Mach-O input must be a linked executable, library or bundle')
	}
	img.format = .macho
	img.arch = if cpu == 0x0100000c { Arch.aarch64 } else { Arch.x86_64 }
	img.abi = if img.arch == .aarch64 { Abi.darwin_arm64 } else { Abi.darwin }
	count := read32(&img.data, base + 16)!
	size := u64(read32(&img.data, base + 20)!)
	if size > u64(slice.size) - 32 { return error('truncated Mach-O load commands') }
	commands_end := base + 32 + size
	mut pos := base + 32
	mut symbols := u64(0)
	mut symbol_count := u64(0)
	mut strings := u64(0)
	mut string_size := u64(0)
	mut indirect := u64(0)
	mut indirect_count := u64(0)
	mut starts := u64(0)
	mut starts_size := u64(0)
	mut export_off := u64(0)
	mut export_size := u64(0)
	mut entry_offset := ~u64(0)
	mut pointer_sections := []MachIndirect{}
	mut segments := []Mapping{}
	mut rebase := MachBlob{}
	mut bind := MachBlob{}
	mut weak_bind := MachBlob{}
	mut lazy_bind := MachBlob{}
	mut chained := MachBlob{}
	for _ in u32(0) .. count {
		if pos > commands_end || commands_end - pos < 8 {
			return error('invalid Mach-O load command count')
		}
		cmd := read32(&img.data, pos)!
		len := u64(read32(&img.data, pos + 4)!)
		if len < 8 || len > commands_end - pos { return error('invalid Mach-O load command size') }
		match cmd {
			0x19 {
				if len < 72 { return error('truncated Mach-O segment command') }
				segment := fixed_string(&img.data, pos + 8, 16)!
				va := read64(&img.data, pos + 24)!
				memsz := read64(&img.data, pos + 32)!
				off := read64(&img.data, pos + 40)!
				filesz := read64(&img.data, pos + 48)!
				prot := read32(&img.data, pos + 60)!
				nsects := u64(read32(&img.data, pos + 64)!)
				flags := read32(&img.data, pos + 68)!
				if filesz > memsz || nsects > (len - 72) / 80 {
					return error('invalid Mach-O segment sizes')
				}
				if off > u64(slice.size) || filesz > u64(slice.size) - off {
					return error('Mach-O segment leaves its slice')
				}
				segments << Mapping{
					va:   va
					size: if segment == '__PAGEZERO' {
						u64(0)
					} else {
						memsz
					}
				}
				if segment != '__PAGEZERO' && memsz != 0 {
					_ = checked_add(va, memsz)!
					img.mappings << Mapping{
						va:          va
						size:        memsz
						file_offset: base + off
						file_size:   filesz
						readable:    prot & 1 != 0
						writable:    prot & 2 != 0 && flags & 0x10 == 0
						executable:  prot & 4 != 0
						relro:       flags & 0x10 != 0
					}
					if off == 0 { img.image_base = va }
				}
				for j in u64(0) .. nsects {
					p := pos + 72 + j * 80
					name := fixed_string(&img.data, p, 16)!
					address := read64(&img.data, p + 32)!
					ssize := read64(&img.data, p + 40)!
					soff := u64(read32(&img.data, p + 48)!)
					sflags := read32(&img.data, p + 64)!
					skind := sflags & 0xff
					bss := skind in [u32(1), 12, 18]
					code := sflags & 0x80000400 != 0 || skind == 8
					img.sections << Section{
						name:        name
						segment:     segment.clone()
						address:     address
						size:        ssize
						file_offset: base + soff
						file_size:   if bss { u64(0) } else { ssize }
						readable:    prot & 1 != 0
						writable:    prot & 2 != 0
						executable:  code
						kind:        if code {
							SectionKind.code
						} else if bss {
							SectionKind.bss
						} else if prot & 2 != 0 {
							SectionKind.data
						} else {
							SectionKind.readonly
						}
						flags:       sflags
					}
					if skind in [u32(6), 7, 8, 16] {
						pointer_sections << MachIndirect{
							address: address
							size:    ssize
							kind:    skind
							first:   read32(&img.data, p + 68)!
							stride:  if skind == 8 { read32(&img.data, p + 72)! } else { u32(8) }
						}
					}
				}
			}
			2 {
				if len < 24 { return error('truncated Mach-O symbol command') }
				symbols = base + u64(read32(&img.data, pos + 8)!)
				symbol_count = u64(read32(&img.data, pos + 12)!)
				strings = base + u64(read32(&img.data, pos + 16)!)
				string_size = u64(read32(&img.data, pos + 20)!)
			}
			0xb {
				if len < 64 { return error('truncated Mach-O dynamic symbol command') }
				indirect = base + u64(read32(&img.data, pos + 56)!)
				indirect_count = u64(read32(&img.data, pos + 60)!)
			}
			0xc, 0x18, 0x80000018, 0x8000001f, 0x20, 0x80000023 {
				if len < 12 { return error('truncated Mach-O dylib command') }
				n := u64(read32(&img.data, pos + 8)!)
				if n < len { img.libraries << cstring(&img.data, pos + n, len - n)! }
			}
			0x1b {
				if len < 24 { return error('truncated Mach-O UUID command') }
				img.build_id = img.data[int(pos + 8)..int(pos + 24)].hex()
			}
			0x26 {
				if len < 16 { return error('truncated Mach-O function-start command') }
				starts = base + u64(read32(&img.data, pos + 8)!)
				starts_size = u64(read32(&img.data, pos + 12)!)
			}
			0x80000028 {
				if len < 24 { return error('truncated Mach-O entry command') }
				entry_offset = read64(&img.data, pos + 8)!
			}
			0x22, 0x80000022 {
				if len < 48 { return error('truncated Mach-O dyld info command') }
				export_off = base + u64(read32(&img.data, pos + 40)!)
				export_size = u64(read32(&img.data, pos + 44)!)
				rebase = MachBlob{ offset: base + u64(read32(&img.data, pos + 8)!), size: u64(read32(&img.data, pos + 12)!) }
				bind = MachBlob{ offset: base + u64(read32(&img.data, pos + 16)!), size: u64(read32(&img.data, pos + 20)!) }
				weak_bind = MachBlob{ offset: base + u64(read32(&img.data, pos + 24)!), size: u64(read32(&img.data, pos + 28)!) }
				lazy_bind = MachBlob{ offset: base + u64(read32(&img.data, pos + 32)!), size: u64(read32(&img.data, pos + 36)!) }
			}
			0x80000033 {
				if len < 16 { return error('truncated Mach-O exports command') }
				export_off = base + u64(read32(&img.data, pos + 8)!)
				export_size = u64(read32(&img.data, pos + 12)!)
			}
			0x80000034 {
				if len < 16 { return error('truncated Mach-O chained fixup command') }
				chained = MachBlob{ offset: base + u64(read32(&img.data, pos + 8)!), size: u64(read32(&img.data, pos + 12)!) }
			}
			5 {
				if img.arch == .aarch64 && len >= 16 + 33 * 8 {
					img.entry = read64(&img.data, pos + 16 + 32 * 8)!
				}
				if img.arch == .x86_64 && len >= 16 + 17 * 8 {
					img.entry = read64(&img.data, pos + 16 + 16 * 8)!
				}
			}
			else {}
		}
		pos += len
	}
	img.mappings.sort(a.va < b.va)
	if entry_offset != ~u64(0) {
		img.entry = img.file_offset_to_va(checked_add(base, entry_offset)!) or { 0 }
		img.add_entry(img.entry, 'entry')
	}
	if rebase.size != 0 {
		macho_rebases(mut img, &segments, rebase) or { img.warnings << err.msg() }
	}
	if bind.size != 0 {
		macho_binds(mut img, &segments, bind, false) or { img.warnings << err.msg() }
	}
	if weak_bind.size != 0 {
		macho_binds(mut img, &segments, weak_bind, false) or { img.warnings << err.msg() }
	}
	if lazy_bind.size != 0 {
		macho_binds(mut img, &segments, lazy_bind, true) or { img.warnings << err.msg() }
	}
	if chained.size != 0 { macho_chained(mut img, chained) or { img.warnings << err.msg() } }
	if symbols != 0 {
		macho_symbols(mut img, symbols, symbol_count, strings, string_size) or { img.warnings << err.msg() }
	}
	if indirect != 0 && symbols != 0 {
		macho_imports(mut img, symbols, symbol_count, strings, string_size, indirect, indirect_count, &pointer_sections) or { img.warnings << err.msg() }
	}
	if img.arch == .aarch64 {
		for i in 0 .. img.sections.len {
			if img.sections[i].name == '__stubs' {
				arm64_scan_stubs(mut img, img.sections[i].address, img.sections[i].size)
			}
		}
	}
	if starts_size != 0 {
		macho_starts(mut img, starts, starts_size) or { img.warnings << err.msg() }
	}
	if export_size != 0 {
		macho_exports(mut img, export_off, export_size) or { img.warnings << err.msg() }
	}
	for i in 0 .. img.sections.len {
		kind := img.sections[i].flags & 0xff
		if kind in [u64(9), 10, 21] {
			address := img.sections[i].address
			ssize := img.sections[i].size
			elf_entry_array(mut img, address, ssize, if kind == 10 {
				'fini_array'
			} else {
				'init_array'
			})
		}
	}
}

fn macho_name(img &Image, symbols u64, count u64, strings u64, size u64, index u64) !string {
	if index >= count { return error('Mach-O symbol index is out of range') }
	off := u64(read32(&img.data, checked_add(symbols, index * 16)!)!)
	if off >= size { return error('Mach-O symbol string is out of range') }
	return cstring(&img.data, checked_add(strings, off)!, size - off)
}

fn macho_symbols(mut img Image, symbols u64, count u64, strings u64, size u64) ! {
	if symbols > u64(img.data.len) || count > (u64(img.data.len) - symbols) / 16 {
		return error('truncated Mach-O symbols')
	}
	for i in u64(0) .. count {
		p := symbols + i * 16
		kind := img.data[int(p + 4)]
		if kind & 0xe0 != 0 || kind & 0x0e != 0x0e { continue }
		address := read64(&img.data, p + 8)!
		name := macho_name(&img, symbols, count, strings, size, i) or { continue }
		if name.len == 0 { continue }
		// An executable segment also contains its header and constant data.
		// Upstream classifies symbols by instruction sections, not segment flags.
		function := img.sections.any(it.executable && address >= it.address && address - it.address < it.size)
		img.symbols << Symbol{
			name:    name.clone()
			address: address
			kind:    if function {
				SymbolKind.function
			} else {
				SymbolKind.object
			}
			binding: if kind & 1 != 0 { 'global' } else { 'local' }
		}
		if function { img.add_function(address, 0, name.clone(), 'symbol') }
		if kind & 1 != 0 { img.exports << Export{ name: name, address: address } }
	}
}

fn macho_imports(mut img Image, symbols u64, count u64, strings u64, size u64, indirect u64, indirect_count u64, sections &[]MachIndirect) ! {
	if indirect > u64(img.data.len) || indirect_count > (u64(img.data.len) - indirect) / 4 {
		return error('truncated Mach-O indirect symbols')
	}
	mut slots := map[u64]int{}
	for index, imported in img.imports {
		if imported.slot !in slots { slots[imported.slot] = index }
	}
	mut by_symbol := map[u64]int{}
	// Dyld bindings are authoritative. Indirect symbols only fill missing
	// pointer slots, and supply a fallback identity for the callable stubs.
	for s in sections {
		if s.kind !in [u32(6), 7, 16] { continue }
		n := s.size / 8
		if u64(s.first) > indirect_count || n > indirect_count - u64(s.first) {
			return error('Mach-O indirect symbol range is out of bounds')
		}
		for j in u64(0) .. n {
			index := u64(read32(&img.data, indirect + (u64(s.first) + j) * 4)!)
			if index & 0xc0000000 != 0 { continue }
			address := checked_add(s.address, j * 8)!
			if existing := slots[address] {
				if index !in by_symbol || existing < by_symbol[index] {
					by_symbol[index] = existing
				}
				continue
			}
			if index >= count { continue }
			symoff := checked_add(symbols, index * 16)!
			check_range(&img.data, symoff, 16)!
			kind := img.data[int(symoff + 4)]
			if kind & 0xe0 != 0 || kind & 0x0e != 0 { continue }
			name := macho_name(&img, symbols, count, strings, size, index) or { continue }
			desc := read16(&img.data, symoff + 6)!
			ordinal := int(desc >> 8)
			library := if ordinal > 0 && ordinal < 0xfd && ordinal <= img.libraries.len {
				img.libraries[ordinal - 1].clone()
			} else {
				''
			}
			slots[address] = img.imports.len
			if index !in by_symbol { by_symbol[index] = img.imports.len }
			img.imports << Import{
				name:    name
				library: library
				slot:    address
				weak:    desc & 0x40 != 0
			}
		}
	}
	mut unmatched := false
	for s in sections {
		if s.kind != 8 || s.stride == 0 { continue }
		span := img.file_span(s.address) or { continue }
		n := min_u64(s.size, u64(span.size)) / u64(s.stride)
		for j in u64(0) .. n {
			stub := checked_add(s.address, j * u64(s.stride))!
			mut has_slot := true
			slot := macho_stub_slot(&img, stub, u64(s.stride)) or {
				has_slot = false
				u64(0)
			}
			mut symbol := u64(0xffffffff)
			if u64(s.first) < indirect_count && j < indirect_count - u64(s.first) {
				symbol = u64(read32(&img.data, indirect + (u64(s.first) + j) * 4)!)
			}
			mut found := if has_slot { slots[slot] or { -1 } } else { -1 }
			if found < 0 { found = by_symbol[symbol] or { -1 } }
			if found < 0 && has_slot && symbol < count {
				symoff := checked_add(symbols, symbol * 16)!
				check_range(&img.data, symoff, 16)!
				kind := img.data[int(symoff + 4)]
				// A weak local definition may have a callable interposition stub.
				if kind & 0xe0 == 0 && kind & 0x0e == 0x0e {
					name := macho_name(&img, symbols, count, strings, size, symbol) or { continue }
					found = img.imports.len
					img.imports << Import{ name: name, slot: slot }
					slots[slot] = found
				}
			}
			if found < 0 {
				unmatched = true
				continue
			}
			img.import_stubs[stub] = img.imports[found].slot
			if img.imports[found].stub == 0 { img.imports[found].stub = stub }
		}
	}
	if unmatched { img.warnings << 'Mach-O stubs that match no import' }
}

// Decode the actual slot before falling back to the indirect symbol. One symbol
// can have both a GOT entry and a lazy slot, so symbol identity alone is ambiguous.
fn macho_stub_slot(img &Image, address u64, size u64) ?u64 {
	span := img.file_span(address)?
	length := min_u64(size, u64(span.size))
	off := u64(span.offset)
	if img.arch == .x86_64 {
		if length < 6 || img.data[span.offset] != 0xff || img.data[span.offset + 1] != 0x25 {
			return none
		}
		displacement := read32(&img.data, off + 2) or { return none }
		return address + 6 + u64(i64(i32(displacement)))
	}
	if length < 8 { return none }
	adrp := read32(&img.data, off) or { return none }
	if adrp & 0x9f000000 != 0x90000000 { return none }
	reg := adrp & 0x1f
	imm := (((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3)
	delta := i64(i32(imm << 11) >> 11) * 4096
	mut slot := (address & ~u64(0xfff)) + u64(delta)
	mut next := read32(&img.data, off + 4) or { return none }
	if next & 0xffc00000 == 0x91000000 && next & 0x1f == reg && (next >> 5) & 0x1f == reg {
		if length < 12 { return none }
		slot += u64((next >> 10) & 0xfff)
		next = read32(&img.data, off + 8) or { return none }
	}
	if next & 0xffc00000 == 0xf9400000 && (next >> 5) & 0x1f == reg {
		return slot + u64(((next >> 10) & 0xfff) * 8)
	}
	return none
}

fn macho_starts(mut img Image, off u64, size u64) ! {
	check_range(&img.data, off, size)!
	mut cursor := Cursor{ pos: off }
	mut address := img.image_base
	for cursor.pos < off + size {
		delta := uleb(&img.data, mut cursor, off + size)!
		if delta == 0 { break }
		address = checked_add(address, delta)!
		img.add_function(address, 0, '', 'function_starts')
	}
}

struct ExportNode {
	offset u64
	prefix string
}

fn macho_exports(mut img Image, off u64, size u64) ! {
	check_range(&img.data, off, size)!
	mut stack := [ExportNode{ offset: 0 }]
	mut seen := map[u64]bool{}
	end := off + size
	for stack.len > 0 {
		node := stack.pop()
		if node.offset >= size || node.offset in seen {
			return error('cyclic or invalid Mach-O export trie')
		}
		seen[node.offset] = true
		mut cursor := Cursor{ pos: off + node.offset }
		terminal := uleb(&img.data, mut cursor, end)!
		if terminal > end - cursor.pos { return error('truncated Mach-O export terminal') }
		children := cursor.pos + terminal
		if terminal > 0 {
			flags := uleb(&img.data, mut cursor, children)!
			if flags & 8 != 0 {
				ordinal := uleb(&img.data, mut cursor, children)!
				forwarder := cstring(&img.data, cursor.pos, children - cursor.pos)!
				img.exports << Export{ name: node.prefix.clone(), ordinal: u32(ordinal), forwarder: forwarder }
			} else {
				value := uleb(&img.data, mut cursor, children)!
				address := if flags & 3 == 2 { value } else { checked_add(img.image_base, value)! }
				img.exports << Export{ name: node.prefix.clone(), address: address }
				img.add_function(address, 0, node.prefix.clone(), 'export')
			}
		}
		cursor.pos = children
		if cursor.pos >= end { return error('truncated Mach-O export child count') }
		count := img.data[int(cursor.pos)]
		cursor.pos++
		for _ in 0 .. int(count) {
			edge := cstring(&img.data, cursor.pos, end - cursor.pos)!
			cursor.pos += u64(edge.len) + 1
			child := uleb(&img.data, mut cursor, end)!
			if node.prefix.len + edge.len > 65536 { return error('oversized Mach-O export name') }
			stack << ExportNode{ offset: child, prefix: node.prefix + edge }
		}
	}
}
