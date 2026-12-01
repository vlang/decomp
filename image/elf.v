// ELF64 loader translated from fast-decomp's fd-image.
module image

struct ElfSection {
	name       u32
	kind       u32
	flags      u64
	address    u64
	offset     u64
	size       u64
	link       u32
	entry_size u64
}

struct ElfSymbol {
	name       u32
	kind       u8
	bind       u8
	visibility u8
	section    u16
	address    u64
	size       u64
}

struct ElfSymbols {
	offset      u64
	count       u64
	strings     u64
	string_size u64
}

fn load_elf(mut img Image) ! {
	check_range(&img.data, 0, 64)!
	if img.data[4] != 2 || img.data[5] != 1 || img.data[6] != 1 {
		return error('only little-endian ELF64 version 1 is supported')
	}
	kind := read16(&img.data, 16)!
	if kind !in [u16(2), 3] {
		return error('ELF input must be a linked executable or shared object')
	}
	machine := read16(&img.data, 18)!
	if machine !in [u16(62), 183] { return error('only x86-64 and AArch64 ELF are supported') }
	img.format = .elf
	img.arch = if machine == 183 { Arch.aarch64 } else { Arch.x86_64 }
	img.abi = if machine == 183 { Abi.aapcs64 } else { Abi.sysv }
	img.entry = read64(&img.data, 24)!
	phoff := read64(&img.data, 32)!
	shoff := read64(&img.data, 40)!
	phsize := u64(read16(&img.data, 54)!)
	shsize := u64(read16(&img.data, 58)!)
	mut phnum := u64(read16(&img.data, 56)!)
	mut shnum := u64(read16(&img.data, 60)!)
	mut shstrndx := u64(read16(&img.data, 62)!)
	if shoff != 0 && shsize >= 64 {
		if shnum == 0 { shnum = read64(&img.data, checked_add(shoff, 32)!) or { 0 } }
		if phnum == 0xffff { phnum = u64(read32(&img.data, checked_add(shoff, 44)!)!) }
		if shstrndx == 0xffff { shstrndx = u64(read32(&img.data, checked_add(shoff, 40)!)!) }
	}
	if phsize < 56 || phnum == 0 { return error('ELF has no usable program header table') }
	if phoff > u64(img.data.len) || phnum > (u64(img.data.len) - phoff) / phsize {
		return error('truncated ELF program header table')
	}
	mut dynamic_off := u64(0)
	mut dynamic_size := u64(0)
	mut frame_hdr := u64(0)
	mut relros := []Mapping{}
	mut lowest := ~u64(0)
	for i in u64(0) .. phnum {
		p := phoff + i * phsize
		ptype := read32(&img.data, p)!
		flags := read32(&img.data, p + 4)!
		off := read64(&img.data, p + 8)!
		va := read64(&img.data, p + 16)!
		filesz := read64(&img.data, p + 32)!
		memsz := read64(&img.data, p + 40)!
		match ptype {
			1 {
				if filesz > memsz { return error('ELF load segment file size exceeds memory size') }
				if memsz > 0 {
					_ = checked_add(va, memsz)!
					img.mappings << Mapping{
						va:          va
						size:        memsz
						file_offset: off
						file_size:   filesz
						readable:    flags & 4 != 0
						writable:    flags & 2 != 0
						executable:  flags & 1 != 0
					}
					lowest = min_u64(lowest, va)
				}
			}
			2 {
				dynamic_off = off
				dynamic_size = filesz
			}
			7 {
				align := read64(&img.data, p + 48)!
				img.tls = Tls{ template_address: va, template_size: filesz, memory_size: memsz, alignment: align }
			}
			4 { elf_notes(mut img, off, filesz) or { img.warnings << err.msg() } }
			0x6474e550 { frame_hdr = va }
			0x6474e552 { relros << Mapping{ va: va, size: memsz } }
			else {}
		}
	}
	if img.mappings.len == 0 { return error('ELF has no loadable segments') }
	img.image_base = lowest
	img.mappings.sort(a.va < b.va)
	for region in relros { elf_relro(mut img, region.va, region.size) }
	img.add_entry(img.entry, 'entry')
	mut raw_sections := []ElfSection{}
	if shnum > 0 && shsize >= 64 && shoff <= u64(img.data.len) {
		if shnum > (u64(img.data.len) - shoff) / shsize {
			img.warnings << 'truncated ELF section table'
			shnum = (u64(img.data.len) - shoff) / shsize
		}
		for i in u64(0) .. shnum {
			p := shoff + i * shsize
			raw_sections << ElfSection{
				name:       read32(&img.data, p)!
				kind:       read32(&img.data, p + 4)!
				flags:      read64(&img.data, p + 8)!
				address:    read64(&img.data, p + 16)!
				offset:     read64(&img.data, p + 24)!
				size:       read64(&img.data, p + 32)!
				link:       read32(&img.data, p + 40)!
				entry_size: read64(&img.data, p + 56)!
			}
		}
	}
	mut names_off := u64(0)
	mut names_size := u64(0)
	if shstrndx < u64(raw_sections.len) {
		names_off = raw_sections[int(shstrndx)].offset
		names_size = raw_sections[int(shstrndx)].size
	}
	mut dynsyms := ElfSymbols{}
	mut frame_va := u64(0)
	mut frame_size := u64(0)
	for sh in raw_sections {
		name := if u64(sh.name) < names_size {
			cstring(&img.data, checked_add(names_off, u64(sh.name))!, names_size - u64(sh.name)) or { '' }
		} else {
			''
		}
		allocated := sh.flags & 2 != 0
		executable := sh.flags & 4 != 0
		writable := sh.flags & 1 != 0
		section_kind := if !allocated {
			SectionKind.other
		} else if executable {
			SectionKind.code
		} else if sh.kind == 8 {
			SectionKind.bss
		} else if writable {
			SectionKind.data
		} else {
			SectionKind.readonly
		}
		img.sections << Section{
			name:        name.clone()
			address:     sh.address
			size:        sh.size
			file_offset: sh.offset
			file_size:   if sh.kind == 8 { u64(0) } else { sh.size }
			readable:    allocated
			writable:    writable
			executable:  executable
			kind:        section_kind
			flags:       sh.flags
		}
		if name == '.eh_frame' {
			frame_va = sh.address
			frame_size = sh.size
		}
		if sh.kind in [u32(2), 11] && int(sh.link) < raw_sections.len && sh.entry_size == 24 {
			strtab := raw_sections[int(sh.link)]
			table := ElfSymbols{ offset: sh.offset, count: sh.size / 24, strings: strtab.offset, string_size: strtab.size }
			elf_symbols(mut img, table, sh.kind == 11) or { img.warnings << err.msg() }
			if sh.kind == 11 { dynsyms = table }
		}
		if sh.kind in [u32(14), 15, 16] && allocated {
			entry_kind := if sh.kind == 14 {
				'init_array'
			} else if sh.kind == 15 {
				'fini_array'
			} else {
				'preinit_array'
			}
			elf_entry_array(mut img, sh.address, sh.size, entry_kind)
		}
		if name == '.gnu_debuglink' {
			img.debug_file = cstring(&img.data, sh.offset, sh.size) or { '' }
		}
	}
	mut tags := map[u64]u64{}
	if dynamic_size != 0 {
		elf_dynamic(mut img, dynamic_off, dynamic_size, mut tags) or { img.warnings << err.msg() }
	}
	if dynsyms.count == 0 && tags[6] != 0 {
		dynsyms = elf_dynamic_symbols(&img, &tags) or { ElfSymbols{} }
		if dynsyms.count > 0 {
			elf_symbols(mut img, dynsyms, true) or { img.warnings << err.msg() }
		}
	}
	versions := elf_versions(&img, &tags, dynsyms) or {
		img.warnings << err.msg()
		ElfVersions{}
	}
	if tags[7] != 0 {
		elf_relocations(mut img, tags[7], tags[8], dynsyms, &versions) or { img.warnings << err.msg() }
	}
	if tags[23] != 0 {
		elf_relocations(mut img, tags[23], tags[2], dynsyms, &versions) or { img.warnings << err.msg() }
	}
	if tags[36] != 0 { elf_relr(mut img, tags[36], tags[35]) or { img.warnings << err.msg() } }
	if tags.len == 0 {
		for sh in raw_sections {
			if sh.kind == 4 && sh.flags & 2 != 0 && int(sh.link) < raw_sections.len {
				symsh := raw_sections[int(sh.link)]
				if int(symsh.link) < raw_sections.len {
					strsh := raw_sections[int(symsh.link)]
					tab := ElfSymbols{ offset: symsh.offset, count: symsh.size / 24, strings: strsh.offset, string_size: strsh.size }
					elf_relocations(mut img, sh.address, sh.size, tab, &versions) or { img.warnings << err.msg() }
				}
			}
		}
	}
	elf_import_stubs(mut img)
	img.add_entry(tags[12], 'init')
	img.add_entry(tags[13], 'fini')
	elf_entry_array(mut img, tags[25], tags[27], 'init_array')
	elf_entry_array(mut img, tags[26], tags[28], 'fini_array')
	elf_entry_array(mut img, tags[32], tags[33], 'preinit_array')
	if frame_va == 0 && frame_hdr != 0 {
		frame_va = eh_frame_start(&img, frame_hdr) or { 0 }
		if span := img.file_span(frame_va) { frame_size = u64(span.size) }
	}
	if frame_va != 0 && frame_size != 0 {
		load_eh_frame(mut img, frame_va, frame_size) or { img.warnings << err.msg() }
	}
}

fn elf_relro(mut img Image, va u64, size u64) {
	if size == 0 || size > ~u64(0) - va { return }
	end := va + size
	mut mappings := []Mapping{}
	for m in img.mappings {
		if m.va >= end || m.va + m.size <= va {
			mappings << m
			continue
		}
		start := if va > m.va { va } else { m.va }
		stop := min_u64(end, m.va + m.size)
		if start > m.va { mappings << submapping(m, m.va, start - m.va, false) }
		mappings << submapping(m, start, stop - start, true)
		if stop < m.va + m.size { mappings << submapping(m, stop, m.va + m.size - stop, false) }
	}
	img.mappings = mappings
}

fn submapping(m Mapping, va u64, size u64, relro bool) Mapping {
	delta := va - m.va
	backed := if delta < m.file_size { min_u64(size, m.file_size - delta) } else { u64(0) }
	return Mapping{
		va:          va
		size:        size
		file_offset: m.file_offset + delta
		file_size:   backed
		readable:    m.readable
		writable:    m.writable && !relro
		executable:  m.executable
		relro:       relro || m.relro
	}
}

fn elf_symbol(img &Image, table ElfSymbols, index u64) !ElfSymbol {
	if index >= table.count { return error('ELF symbol index is out of range') }
	p := checked_add(table.offset, index * 24)!
	check_range(&img.data, p, 24)!
	return ElfSymbol{
		name:       read32(&img.data, p)!
		kind:       img.data[int(p + 4)] & 15
		bind:       img.data[int(p + 4)] >> 4
		visibility: img.data[int(p + 5)] & 3
		section:    read16(&img.data, p + 6)!
		address:    read64(&img.data, p + 8)!
		size:       read64(&img.data, p + 16)!
	}
}

fn elf_symbol_name(img &Image, table ElfSymbols, sym ElfSymbol) !string {
	if u64(sym.name) >= table.string_size {
		return error('ELF symbol string offset is out of range')
	}
	return cstring(&img.data, checked_add(table.strings, u64(sym.name))!, table.string_size - u64(sym.name))
}

fn elf_symbols(mut img Image, table ElfSymbols, dynamic bool) ! {
	check_range(&img.data, table.offset, table.count * 24)!
	for i in u64(0) .. table.count {
		sym := elf_symbol(&img, table, i)!
		if sym.section == 0 || sym.kind in [u8(3), 4, 6] { continue }
		name := elf_symbol_name(&img, table, sym) or { continue }
		if name.len == 0 { continue }
		kind := if sym.kind in [u8(2), 10] {
			SymbolKind.function
		} else if sym.kind == 1 {
			SymbolKind.object
		} else {
			SymbolKind.other
		}
		binding := if sym.bind == 2 {
			'weak'
		} else if sym.bind == 1 {
			'global'
		} else {
			'local'
		}
		img.symbols << Symbol{ name: name.clone(), address: sym.address, size: sym.size, kind: kind, binding: binding }
		if kind == .function { img.add_function(sym.address, sym.size, name.clone(), 'symbol') }
		if dynamic && sym.bind in [u8(1), 2, 10] && sym.visibility in [u8(0), 3] {
			img.exports << Export{ name: name, address: sym.address }
		}
	}
}

fn elf_dynamic(mut img Image, off u64, size u64, mut tags map[u64]u64) ! {
	check_range(&img.data, off, size)!
	mut needed := []u64{}
	for i in u64(0) .. size / 16 {
		tag := read64(&img.data, off + i * 16)!
		value := read64(&img.data, off + i * 16 + 8)!
		if tag == 0 { break }
		if tag == 1 { needed << value } else { tags[tag] = value }
	}
	strsize := tags[10]
	if strtab := img.file_offset(tags[5]) {
		for index in needed {
			if index < strsize {
				name := cstring(&img.data, checked_add(strtab, index)!, strsize - index) or { continue }
				img.libraries << name
			}
		}
	}
}

fn elf_dynamic_symbols(img &Image, tags &map[u64]u64) !ElfSymbols {
	off := img.file_offset(tags[6]) or { return error('unmapped ELF dynamic symbol table') }
	strings := img.file_offset(tags[5]) or { return error('unmapped ELF dynamic string table') }
	mut count := u64(0)
	if tags[4] != 0 { count = u64(img.read_u32(tags[4] + 4) or { 0 }) }
	if count == 0 && tags[0x6ffffef5] != 0 {
		hash := tags[0x6ffffef5]
		buckets := img.read_u32(hash) or { return error('invalid GNU hash table') }
		first := img.read_u32(hash + 4) or { return error('invalid GNU hash table') }
		bloom := img.read_u32(hash + 8) or { return error('invalid GNU hash table') }
		bucket_va := checked_add(hash, 16 + u64(bloom) * 8)!
		if buckets > u32(img.data.len / 4) { return error('oversized GNU hash table') }
		mut largest := first
		for i in u32(0) .. buckets {
			largest = max_u32(largest, img.read_u32(bucket_va + u64(i) * 4) or { 0 })
		}
		count = u64(first)
		if largest >= first && largest != 0 {
			chains := checked_add(bucket_va, u64(buckets) * 4)!
			mut index := u64(largest)
			for _ in 0 .. img.data.len / 4 {
				word := img.read_u32(chains + (index - u64(first)) * 4) or { break }
				index++
				if word & 1 != 0 {
					count = index
					break
				}
			}
		}
	}
	if count > (u64(img.data.len) - off) / 24 {
		return error('ELF dynamic symbol count exceeds file')
	}
	return ElfSymbols{ offset: off, count: count, strings: strings, string_size: tags[10] }
}

fn elf_relocations(mut img Image, va u64, size u64, table ElfSymbols, versions &ElfVersions) ! {
	span := img.file_span(va) or { return error('unmapped ELF relocation table') }
	if size > u64(span.size) { return error('truncated ELF relocation table') }
	for i in u64(0) .. size / 24 {
		p := u64(span.offset) + i * 24
		slot := read64(&img.data, p)!
		info := read64(&img.data, p + 8)!
		addend := read64(&img.data, p + 16)!
		entry := apply_elf_relocation(mut img, table, versions, slot, info, addend)
		img.relocations << entry
	}
}

fn apply_elf_relocation(mut img Image, table ElfSymbols, versions &ElfVersions, slot u64, info u64, addend u64) Relocation {
	kind := u32(info)
	index := info >> 32
	mut entry := Relocation{ slot: slot, source: .elf_rela, kind: kind, addend: i64(addend) }
	if kind == 0 {
		entry.status = .skipped
		return entry
	}
	relative := if img.arch == .aarch64 { u32(1027) } else { u32(8) }
	ifunc := if img.arch == .aarch64 { u32(1032) } else { u32(37) }
	copy_relocation := if img.arch == .aarch64 { u32(1024) } else { u32(5) }
	if kind == relative || kind == ifunc {
		img.pointers << PointerSlot{ slot: slot, target: addend, ifunc: kind == ifunc }
		if kind == ifunc { img.add_function(addend, 0, '', 'ifunc') }
		entry.width = 8
		entry.target = addend
		entry.status = if kind == ifunc { .resolver } else { .resolved }
		return entry
	}
	supported := if img.arch == .aarch64 {
		kind in [u32(257), 1024, 1025, 1026]
	} else {
		kind in [u32(1), 5, 6, 7]
	}
	if supported && kind != copy_relocation {
		entry.width = 8
	} else if img.arch == .x86_64 && kind == 2 {
		entry.width = 4
	}
	if supported { entry.status = .unresolved }
	if index == 0 { return entry }
	sym := elf_symbol(&img, table, index) or { return entry }
	if supported && kind == copy_relocation { entry.width = sym.size }
	if supported && sym.section != 0 && kind != copy_relocation {
		entry.symbol = elf_symbol_name(&img, table, sym) or { '' }
		target := sym.address + addend
		img.pointers << PointerSlot{ slot: slot, target: target }
		entry.target = target
		entry.status = .resolved
		return entry
	}
	entry.symbol = elf_symbol_name(&img, table, sym) or { return entry }
	if !supported { return entry }
	identity := versions.of_symbol(&img, index) or { ElfVersion{} }
	img.imports << Import{ name: entry.symbol.clone(), library: identity.library.clone(), version: identity.version.clone(), slot: slot, weak: sym.bind == 2 }
	entry.library = identity.library.clone()
	entry.status = .binding
	return entry
}

fn elf_relr(mut img Image, va u64, size u64) ! {
	span := img.file_span(va) or { return error('unmapped RELR table') }
	if size > u64(span.size) { return error('truncated RELR table') }
	mut cursor := u64(0)
	for i in u64(0) .. size / 8 {
		word := read64(&img.data, u64(span.offset) + i * 8)!
		if word & 1 == 0 {
			cursor = word
			img.record_relr(cursor)
			cursor = checked_add(cursor, 8)!
		} else {
			for bit in 1 .. 64 {
				if word & (u64(1) << bit) != 0 {
					slot := checked_add(cursor, u64(bit - 1) * 8)!
					img.record_relr(slot)
				}
			}
			cursor = checked_add(cursor, 63 * 8)!
		}
	}
}

fn elf_entry_array(mut img Image, va u64, size u64, kind string) {
	if va == 0 || size / 8 > u64(img.data.len / 8) { return }
	for i in u64(0) .. size / 8 {
		address := checked_add(va, i * 8) or { break }
		target := img.read_pointer(address) or { continue }
		if target != 0 && target != ~u64(0) { img.add_entry(target, kind.clone()) }
	}
}

fn elf_notes(mut img Image, off u64, size u64) ! {
	check_range(&img.data, off, size)!
	mut pos := off
	end := off + size
	for pos <= end && end - pos >= 12 {
		namesz := u64(read32(&img.data, pos)!)
		descsz := u64(read32(&img.data, pos + 4)!)
		kind := read32(&img.data, pos + 8)!
		pos += 12
		name_span := (namesz + 3) & ~u64(3)
		desc_span := (descsz + 3) & ~u64(3)
		if name_span > end - pos || desc_span > end - pos - name_span {
			return error('truncated ELF note')
		}
		if namesz >= 3 && kind == 3 && fixed_string(&img.data, pos, 3)! == 'GNU' {
			img.build_id = img.data[int(pos + name_span)..int(pos + name_span + descsz)].hex()
		}
		pos += name_span + desc_span
	}
}

fn max_u32(a u32, b u32) u32 { return if a > b { a } else { b } }
