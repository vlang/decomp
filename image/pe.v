// PE32+ loader translated from fast-decomp's fd-image.
module image

struct PeDirectory {
	address u64
	size    u64
}

fn load_pe(mut img Image) ! {
	pe := u64(read32(&img.data, 0x3c)!)
	check_range(&img.data, pe, 24)!
	if read32(&img.data, pe)! != 0x4550 { return error('MZ executable has no PE signature') }
	machine := read16(&img.data, pe + 4)!
	if machine !in [u16(0x8664), 0xaa64] {
		return error('only x86-64 and ARM64 PE images are supported')
	}
	count := u64(read16(&img.data, pe + 6)!)
	symbols_off := u64(read32(&img.data, pe + 12)!)
	symbol_count := u64(read32(&img.data, pe + 16)!)
	opt_size := u64(read16(&img.data, pe + 20)!)
	opt := pe + 24
	if opt_size < 112 { return error('truncated PE32+ optional header') }
	check_range(&img.data, opt, opt_size)!
	if read16(&img.data, opt)! != 0x20b { return error('only PE32+ (64-bit) images are supported') }
	img.format = .pe
	img.arch = if machine == 0xaa64 { Arch.aarch64 } else { Arch.x86_64 }
	img.abi = if machine == 0xaa64 { Abi.windows_arm64 } else { Abi.win64 }
	img.image_base = read64(&img.data, opt + 24)!
	entry_rva := u64(read32(&img.data, opt + 16)!)
	section_align := read32(&img.data, opt + 32)!
	headers_size := u64(read32(&img.data, opt + 60)!)
	dir_count := min_u64(u64(read32(&img.data, opt + 108)!), min_u64(16, (opt_size - 112) / 8))
	mut dirs := [16]PeDirectory{}
	for i in u64(0) .. dir_count {
		address := u64(read32(&img.data, opt + 112 + i * 8)!)
		size := u64(read32(&img.data, opt + 116 + i * 8)!)
		if address != 0 && size != 0 {
			dirs[int(i)] = PeDirectory{ address: checked_add(img.image_base, address)!, size: size }
		}
	}
	table := opt + opt_size
	if count > (u64(img.data.len) - table) / 40 { return error('truncated PE section table') }
	mut lowest_rva := ~u64(0)
	for i in u64(0) .. count {
		p := table + i * 40
		mut name := fixed_string(&img.data, p, 8)!
		if name.starts_with('/') && symbols_off != 0 {
			index := name[1..].u64()
			strtab := checked_add(symbols_off, symbol_count * 18)!
			name = cstring(&img.data, checked_add(strtab, index)!, 4096) or { name.clone() }
		}
		virtual_size := u64(read32(&img.data, p + 8)!)
		rva := u64(read32(&img.data, p + 12)!)
		raw_size := u64(read32(&img.data, p + 16)!)
		raw_ptr := u64(read32(&img.data, p + 20)!)
		flags := read32(&img.data, p + 36)!
		size := if virtual_size == 0 { raw_size } else { virtual_size }
		file_size := if raw_ptr == 0 { u64(0) } else { min_u64(raw_size, size) }
		off := if section_align >= 0x1000 { raw_ptr & ~u64(0x1ff) } else { raw_ptr }
		va := checked_add(img.image_base, rva)!
		_ = checked_add(va, size)!
		readable := flags & 0x40000000 != 0
		writable := flags & 0x80000000 != 0
		executable := flags & 0x20000020 != 0
		kind := if executable {
			SectionKind.code
		} else if flags & 0x02000000 != 0 || !readable {
			SectionKind.other
		} else if file_size == 0 {
			SectionKind.bss
		} else if writable {
			SectionKind.data
		} else {
			SectionKind.readonly
		}
		img.sections << Section{
			name:        name
			address:     va
			size:        size
			file_offset: off
			file_size:   file_size
			readable:    readable
			writable:    writable
			executable:  executable
			kind:        kind
			flags:       flags
		}
		if size > 0 {
			img.mappings << Mapping{
				va:          va
				size:        size
				file_offset: off
				file_size:   file_size
				readable:    readable
				writable:    writable
				executable:  executable
			}
			lowest_rva = min_u64(lowest_rva, rva)
		}
	}
	if headers_size > 0 {
		header_mem := min_u64(headers_size, lowest_rva)
		img.mappings << Mapping{ va: img.image_base, size: header_mem, file_size: header_mem, readable: true }
	}
	img.mappings.sort(a.va < b.va)
	if entry_rva != 0 {
		img.entry = checked_add(img.image_base, entry_rva)!
		img.add_entry(img.entry, 'entry')
	}
	if dirs[1].address != 0 { pe_imports(mut img, dirs[1], false) or { img.warnings << err.msg() } }
	if dirs[13].address != 0 {
		pe_imports(mut img, dirs[13], true) or { img.warnings << err.msg() }
	}
	if dirs[0].address != 0 { pe_exports(mut img, dirs[0]) or { img.warnings << err.msg() } }
	if dirs[3].address != 0 { pe_pdata(mut img, dirs[3]) or { img.warnings << err.msg() } }
	if dirs[5].address != 0 { pe_relocations(mut img, dirs[5]) or { img.warnings << err.msg() } }
	if dirs[10].address != 0 { pe_load_config(mut img, dirs[10]) or { img.warnings << err.msg() } }
	if dirs[9].address != 0 { pe_tls(mut img, dirs[9]) or { img.warnings << err.msg() } }
	if dirs[6].address != 0 { pe_debug(mut img, dirs[6]) or { img.warnings << err.msg() } }
	if img.arch == .aarch64 {
		for i in 0 .. img.mappings.len {
			if img.mappings[i].executable {
				arm64_scan_stubs(mut img, img.mappings[i].va, img.mappings[i].file_size)
			}
		}
	}
	if symbols_off != 0 {
		pe_coff_symbols(mut img, symbols_off, symbol_count) or { img.warnings << err.msg() }
	}
}

fn pe_field(img &Image, va u64) !u32 {
	return img.read_u32(va) or { return error('truncated PE metadata at VA 0x${va:x}') }
}

fn pe_imports(mut img Image, dir PeDirectory, delayed bool) ! {
	step := if delayed { u64(32) } else { u64(20) }
	if dir.size / step > u64(img.data.len) / step { return error('oversized PE import directory') }
	mut budget := img.data.len / 8 + 16
	for i in u64(0) .. dir.size / step {
		p := checked_add(dir.address, i * step)!
		mut lookup := u64(0)
		mut slot := u64(0)
		mut name_rva := u64(0)
		if delayed {
			attrs := pe_field(&img, p)!
			name_rva = u64(pe_field(&img, p + 4)!)
			slot = u64(pe_field(&img, p + 12)!)
			lookup = u64(pe_field(&img, p + 16)!)
			if name_rva == 0 && slot == 0 && lookup == 0 { break }
			if attrs & 1 == 0 {
				return error('unsupported PE delay import descriptor with absolute 32-bit addresses')
			}
		} else {
			lookup = u64(pe_field(&img, p)!)
			name_rva = u64(pe_field(&img, p + 12)!)
			slot = u64(pe_field(&img, p + 16)!)
			if name_rva == 0 && slot == 0 && lookup == 0 { break }
		}
		if lookup == 0 { lookup = slot }
		lookup = checked_add(img.image_base, lookup)!
		slot = checked_add(img.image_base, slot)!
		library := img.string_at(checked_add(img.image_base, name_rva)!, 4096) or { return error('invalid PE import library name') }
		img.libraries << library.clone()
		mut n := u64(0)
		for budget > 0 {
			budget--
			thunk := img.read_u64(checked_add(lookup, n * 8)!) or { return error('truncated PE import thunk table') }
			if thunk == 0 { break }
			by_ordinal := thunk & (u64(1) << 63) != 0
			ordinal := if by_ordinal { u32(thunk & 0xffff) } else { u32(0) }
			name := if by_ordinal {
				'ordinal_${ordinal}'
			} else {
				img.string_at(checked_add(img.image_base, checked_add(thunk, 2)!)!, 65536) or { return error('invalid PE import name') }
			}
			img.imports << Import{ name: name, library: library.clone(), slot: checked_add(slot, n * 8)!, ordinal: ordinal, delayed: delayed }
			n++
		}
		if budget <= 0 { return error('PE import thunk table exhausted file-size budget') }
	}
}

fn pe_exports(mut img Image, dir PeDirectory) ! {
	base_ordinal := pe_field(&img, dir.address + 16)!
	count := pe_field(&img, dir.address + 20)!
	names := pe_field(&img, dir.address + 24)!
	addresses := checked_add(img.image_base, u64(pe_field(&img, dir.address + 28)!))!
	names_va := checked_add(img.image_base, u64(pe_field(&img, dir.address + 32)!))!
	ordinals := checked_add(img.image_base, u64(pe_field(&img, dir.address + 36)!))!
	if count > u32(img.data.len / 4) || names > u32(img.data.len / 4) {
		return error('oversized PE export table')
	}
	mut by_ordinal := map[u32]string{}
	for i in u32(0) .. names {
		name_va := checked_add(img.image_base, u64(pe_field(&img, names_va + u64(i) * 4)!))!
		ordinal := u32(img.read_u16(ordinals + u64(i) * 2) or { return error('invalid PE export ordinal') })
		name := img.string_at(name_va, 65536) or { return error('invalid PE export name') }
		by_ordinal[ordinal] = name
	}
	for i in u32(0) .. count {
		rva := pe_field(&img, addresses + u64(i) * 4)!
		if rva == 0 { continue }
		address := checked_add(img.image_base, u64(rva))!
		name := if i in by_ordinal { by_ordinal[i].clone() } else { 'ordinal_${base_ordinal + i}' }
		forwarded := address >= dir.address && address - dir.address < dir.size
		forwarder := if forwarded { img.string_at(address, 65536) or { '' } } else { '' }
		img.exports << Export{ name: name.clone(), address: if forwarded { u64(0) } else { address }, ordinal: base_ordinal + i, forwarder: forwarder }
		if !forwarded {
			img.symbols << Symbol{
				name:    name.clone()
				address: address
				kind:    if img.is_executable(address) {
					SymbolKind.function
				} else {
					SymbolKind.object
				}
				binding: 'global'
			}
			img.add_function(address, 0, name, 'export')
		}
	}
}

fn pe_pdata(mut img Image, dir PeDirectory) ! {
	if img.arch == .aarch64 {
		pe_arm64_pdata(mut img, dir)!
		return
	}
	if dir.size / 12 > u64(img.data.len / 12) { return error('oversized PE exception table') }
	mut handlers := []HandlerRecord{}
	for i in u64(0) .. dir.size / 12 {
		p := checked_add(dir.address, i * 12)!
		start := u64(pe_field(&img, p)!)
		end := u64(pe_field(&img, p + 4)!)
		mut unwind := u64(pe_field(&img, p + 8)!)
		if unwind & 1 != 0 {
			unwind = u64(img.read_u32(checked_add(img.image_base, unwind & ~u64(1))! + 8) or { u32(0) })
		}
		if start == 0 || end <= start { continue }
		address := checked_add(img.image_base, start)!
		img.add_function(address, end - start, '', 'pdata')
		// Handler addresses are separate entry points. Chained unwind records
		// describe fragments and are deliberately not invented as calls.
		if unwind != 0 && unwind & 1 == 0 {
			u := checked_add(img.image_base, unwind)!
			flags := img.read_u8(u) or { continue }
			codes := img.read_u8(u + 2) or { continue }
			annotate_pe_unwind(mut img, address, u, flags, codes)
			if (flags >> 3) & 3 != 0 && (flags >> 3) & 4 == 0 {
				handler_off := u + 4 + ((u64(codes) + 1) & ~u64(1)) * 2
				if handler := img.read_u32(handler_off) {
					address_ := checked_add(img.image_base, u64(handler))!
					img.add_function(address_, 0, '', 'exception_handler')
					if img.is_executable(address_) {
						handlers << HandlerRecord{ start: address, handler: address_, data: checked_add(handler_off, 4)! }
					}
				}
			}
		}
	}
	analyze_msvc_eh(mut img, &handlers)
}

fn pe_relocations(mut img Image, dir PeDirectory) ! {
	mut offset := u64(0)
	for offset < dir.size {
		if dir.size - offset < 8 { return error('truncated PE relocation block') }
		p := checked_add(dir.address, offset)!
		page := u64(pe_field(&img, p)!)
		size := u64(pe_field(&img, p + 4)!)
		if size < 8 || size > dir.size - offset { return error('invalid PE relocation block size') }
		count := (size - 8) / 2
		for i := u64(0); i < count; i++ {
			word := img.read_u16(p + 8 + i * 2) or { return error('truncated PE relocation entry') }
			kind := u32(word >> 12)
			if kind == 0 { continue } // ABSOLUTE entries fill unused space.
			slot := checked_add(img.image_base, page + u64(word & 0xfff))!
			width := match kind {
				1, 2, 4 { u64(2) }
				3 { u64(4) }
				10 { u64(8) }
				else { u64(0) }
			}
			mut entry := Relocation{ slot: slot, source: .pe_base, kind: kind, width: width }
			if kind == 10 {
				entry.status = .unresolved
				if target := img.read_u64(slot) {
					img.pointers << PointerSlot{ slot: slot, target: target }
					entry.status = .resolved
					entry.target = target
				}
			}
			if kind == 4 {
				i++
				if i >= count { return error('truncated PE HIGHADJ relocation') }
				low := img.read_u16(p + 8 + i * 2) or { return error('truncated PE HIGHADJ relocation') }
				entry.addend = i64(i16(low))
			}
			img.relocations << entry
		}
		offset += size
	}
}

fn pe_tls(mut img Image, dir PeDirectory) ! {
	start := img.read_u64(dir.address) or { return error('truncated PE TLS directory') }
	end := img.read_u64(dir.address + 8) or { return error('truncated PE TLS directory') }
	index := img.read_u64(dir.address + 16) or { return error('truncated PE TLS directory') }
	zero_fill := u64(pe_field(&img, dir.address + 32)!)
	characteristics := pe_field(&img, dir.address + 36)!
	if end < start { return error('PE TLS template ends before it starts') }
	align_bits := (characteristics >> 20) & 15
	img.tls = Tls{
		template_address: start
		template_size:    end - start
		memory_size:      checked_add(end - start, zero_fill)!
		alignment:        if align_bits == 0 { u64(0) } else { u64(1) << (align_bits - 1) }
		index_address:    index
	}

	callbacks := img.read_u64(dir.address + 24) or { return error('truncated PE TLS directory') }
	if callbacks == 0 { return }
	for i in 0 .. img.data.len / 8 {
		target := img.read_pointer(checked_add(callbacks, u64(i) * 8)!) or { return error('truncated PE TLS callbacks') }
		if target == 0 { return }
		img.add_entry(target, 'tls')
	}
	return error('unterminated PE TLS callback table')
}

fn pe_debug(mut img Image, dir PeDirectory) ! {
	if dir.size / 28 > u64(img.data.len / 28) { return error('oversized PE debug directory') }
	for i in u64(0) .. dir.size / 28 {
		p := checked_add(dir.address, i * 28)!
		if pe_field(&img, p + 12)! != 2 { continue }
		size := u64(pe_field(&img, p + 16)!)
		off := u64(pe_field(&img, p + 24)!)
		if size >= 24 && read32(&img.data, off)! == 0x53445352 {
			check_range(&img.data, off, size)!
			img.debug_file = cstring(&img.data, off + 24, size - 24)!
			img.build_id = img.data[int(off + 4)..int(off + 20)].hex()
			mut guid := [16]u8{}
			for j in 0 .. 16 { guid[j] = img.data[int(off) + 4 + j] }
			img.codeview = CodeView{ guid: guid, age: read32(&img.data, off + 20)!, path: img.debug_file.clone() }
		}
	}
}

fn pe_coff_symbols(mut img Image, off u64, count u64) ! {
	if off > u64(img.data.len) || count > (u64(img.data.len) - off) / 18 {
		return error('truncated COFF symbol table')
	}
	strtab := off + count * 18
	strsize := u64(read32(&img.data, strtab) or { 0 })
	mut i := u64(0)
	for i < count {
		p := off + i * 18
		value := u64(read32(&img.data, p + 8)!)
		section := int(i16(read16(&img.data, p + 12)!))
		typ := read16(&img.data, p + 14)!
		storage := img.data[int(p + 16)]
		aux := u64(img.data[int(p + 17)])
		if section > 0 && section <= img.sections.len && storage in [u8(2), 3, 6] {
			name := if read32(&img.data, p)! == 0 {
				index := u64(read32(&img.data, p + 4)!)
				if index < strsize {
					cstring(&img.data, strtab + index, strsize - index) or { '' }
				} else {
					''
				}
			} else {
				fixed_string(&img.data, p, 8)!
			}
			address := checked_add(img.sections[section - 1].address, value)!
			function := typ & 0x20 != 0 || (img.sections[section - 1].executable && storage == 2)
			if name.len != 0 && !name.starts_with('.') {
				img.symbols << Symbol{
					name:    name.clone()
					address: address
					kind:    if function {
						SymbolKind.function
					} else {
						SymbolKind.object
					}
					binding: if storage == 2 { 'global' } else { 'local' }
				}
				if function { img.add_function(address, 0, name, 'coff_symbol') }
			}
		}
		i += 1 + aux
	}
}

fn pe_load_config(mut img Image, dir PeDirectory) ! {
	size := u64(pe_field(&img, dir.address)!)
	if size >= 0x60 { img.security_cookie = img.read_u64(dir.address + 0x58) or { 0 } }
	if size >= 0x80 {
		for delta in [u64(0x70), 0x78] {
			slot := img.read_u64(dir.address + delta) or { 0 }
			if slot != 0 { img.guard_slots << slot }
		}
	}
	if size < 0x90 { return }
	table := img.read_u64(dir.address + 0x80) or { return error('truncated PE guard function table pointer') }
	count := img.read_u64(dir.address + 0x88) or { return error('truncated PE guard function count') }
	if table == 0 || count == 0 { return }
	flags := if size >= 0x94 { pe_field(&img, dir.address + 0x90)! } else { u32(0) }
	stride := u64(4) + u64(flags >> 28)
	span := img.file_span(table) or { return error('PE guard function table is not file-backed') }
	if count > u64(span.size) / stride { return error('truncated PE guard function table') }
	for i in u64(0) .. count {
		rva := read32(&img.data, u64(span.offset) + i * stride)!
		img.add_function(checked_add(img.image_base, u64(rva))!, 0, '', 'cf_guard')
	}
}
