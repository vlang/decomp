// Native translation of fd-image's dyld opcode and chained-fixup readers.
module image

struct MachBlob {
	offset u64
	size   u64
}

struct FixupPosition {
mut:
	start   u64
	end     u64
	address u64
}

fn (mut p FixupPosition) set(segments &[]Mapping, index u8, offset u64) ! {
	if int(index) >= segments.len || segments[int(index)].size == 0 {
		return error('Mach-O fixup names an invalid segment')
	}
	m := segments[int(index)]
	p.start = m.va
	p.end = checked_add(m.va, m.size)!
	p.address = checked_add(m.va, offset)!
}

fn (p &FixupPosition) slot() !u64 {
	if p.address < p.start || p.address >= p.end || p.end - p.address < 8 {
		return error('Mach-O fixup leaves its segment')
	}
	return p.address
}

fn macho_rebases(mut img Image, segments &[]Mapping, blob MachBlob) ! {
	check_range(&img.data, blob.offset, blob.size)!
	mut cursor := Cursor{ pos: blob.offset }
	end := blob.offset + blob.size
	mut p := FixupPosition{}
	mut kind := u8(0)
	mut budget := u64(img.data.len / 8 + 1)
	for cursor.pos < end {
		byte := img.data[int(cursor.pos)]
		cursor.pos++
		opcode := byte & 0xf0
		imm := byte & 15
		mut count := u64(0)
		mut step := u64(8)
		match opcode {
			0 { break }
			0x10 {
				kind = imm
				continue
			}
			0x20 {
				offset := uleb(&img.data, mut cursor, end)!
				p.set(segments, imm, offset)!
				continue
			}
			0x30 {
				p.address = checked_add(p.address, uleb(&img.data, mut cursor, end)!)!
				continue
			}
			0x40 {
				p.address = checked_add(p.address, u64(imm) * 8)!
				continue
			}
			0x50 { count = imm }
			0x60 { count = uleb(&img.data, mut cursor, end)! }
			0x70 {
				count = 1
				step = checked_add(uleb(&img.data, mut cursor, end)!, 8)!
			}
			0x80 {
				count = uleb(&img.data, mut cursor, end)!
				step = checked_add(uleb(&img.data, mut cursor, end)!, 8)!
			}
			else { return error('unknown Mach-O rebase opcode') }
		}
		if count > budget { return error('Mach-O rebase count exceeds file-size budget') }
		budget -= count
		for _ in u64(0) .. count {
			slot := p.slot()!
			mut entry := Relocation{ slot: slot, source: .macho_rebase, kind: u32(kind), width: macho_fixup_width(kind) }
			if kind == 1 {
				target := img.read_u64(slot) or { return error('Mach-O rebase reads unmapped memory') }
				img.pointers << PointerSlot{ slot: slot, target: target }
				entry.status = .resolved
				entry.target = target
			}
			img.relocations << entry
			p.address = checked_add(p.address, step)!
		}
	}
}

fn macho_fixup_width(kind u8) u64 {
	return match kind {
		1 { u64(8) }
		2, 3 { u64(4) }
		else { u64(0) }
	}
}

fn macho_library(img &Image, ordinal i64) string {
	if ordinal > 0 && ordinal <= img.libraries.len {
		return img.libraries[int(ordinal) - 1].clone()
	}
	return ''
}

fn macho_binds(mut img Image, segments &[]Mapping, blob MachBlob, lazy bool) ! {
	check_range(&img.data, blob.offset, blob.size)!
	mut cursor := Cursor{ pos: blob.offset }
	end := blob.offset + blob.size
	mut p := FixupPosition{}
	mut kind := u8(1)
	mut ordinal := i64(0)
	mut addend := i64(0)
	mut name := ''
	mut weak := false
	mut budget := u64(img.data.len / 8 + 1)
	for cursor.pos < end {
		byte := img.data[int(cursor.pos)]
		cursor.pos++
		opcode := byte & 0xf0
		imm := byte & 15
		mut count := u64(0)
		mut step := u64(8)
		match opcode {
			0 {
				if lazy { continue }
				break
			}
			0x10 {
				ordinal = i64(imm)
				continue
			}
			0x20 {
				ordinal = i64(uleb(&img.data, mut cursor, end)!)
				continue
			}
			0x30 {
				ordinal = if imm == 0 { i64(0) } else { i64(i8(0xf0 | imm)) }
				continue
			}
			0x40 {
				weak = imm & 1 != 0
				name = cstring(&img.data, cursor.pos, end - cursor.pos)!
				cursor.pos += u64(name.len) + 1
				continue
			}
			0x50 {
				kind = imm
				continue
			}
			0x60 {
				addend = sleb(&img.data, mut cursor, end)!
				continue
			}
			0x70 {
				offset := uleb(&img.data, mut cursor, end)!
				p.set(segments, imm, offset)!
				continue
			}
			0x80 {
				p.address = checked_add(p.address, uleb(&img.data, mut cursor, end)!)!
				continue
			}
			0x90 { count = 1 }
			0xa0 {
				count = 1
				step = checked_add(uleb(&img.data, mut cursor, end)!, 8)!
			}
			0xb0 {
				count = 1
				step = u64(imm) * 8 + 8
			}
			0xc0 {
				count = uleb(&img.data, mut cursor, end)!
				step = checked_add(uleb(&img.data, mut cursor, end)!, 8)!
			}
			0xd0 { return error('threaded Mach-O bind opcodes are unsupported (as in upstream)') }
			else { return error('unknown Mach-O bind opcode') }
		}
		if count > budget { return error('Mach-O bind count exceeds file-size budget') }
		budget -= count
		for _ in u64(0) .. count {
			slot := p.slot()!
			library := macho_library(&img, ordinal)
			if kind == 1 {
				img.imports << Import{ name: name.clone(), library: library.clone(), slot: slot, weak: weak, addend: addend }
			}
			img.relocations << Relocation{
				slot:    slot
				source:  if lazy { RelocationSource.macho_lazy_bind } else { .macho_bind }
				kind:    u32(kind)
				width:   macho_fixup_width(kind)
				status:  if kind == 1 { RelocationStatus.binding } else { .unsupported }
				addend:  addend
				symbol:  name.clone()
				library: library
			}
			p.address = checked_add(p.address, step)!
		}
	}
}

struct ChainedImport {
	ordinal i64
	weak    bool
	name    string
	addend  i64
}

struct ChainedFixup {
	bind    bool
	ordinal u32
	addend  i64
	target  u64
	next    u64
}

fn chain_bits(raw u64, lo int, width int) u64 { return (raw >> lo) & ((u64(1) << width) - 1) }

fn decode_chain(raw u64, format u16, base u64) ChainedFixup {
	if format in [u16(2), 6] {
		next := chain_bits(raw, 51, 12)
		if raw >> 63 != 0 {
			return ChainedFixup{ bind: true, ordinal: u32(chain_bits(raw, 0, 24)), addend: i64(chain_bits(raw, 24, 8)), next: next }
		}
		mut target := chain_bits(raw, 0, 36) | (chain_bits(raw, 36, 8) << 56)
		if format == 6 { target += base }
		return ChainedFixup{ target: target, next: next }
	}
	next := chain_bits(raw, 51, 11)
	auth := raw >> 63 != 0
	bind := chain_bits(raw, 62, 1) != 0
	if bind {
		ordinal_bits := if format == 12 { 24 } else { 16 }
		addend := if auth { i64(0) } else { i64(chain_bits(raw, 32, 19) << 45) >> 45 }
		return ChainedFixup{ bind: true, ordinal: u32(chain_bits(raw, 0, ordinal_bits)), addend: addend, next: next }
	}
	if auth { return ChainedFixup{ target: base + chain_bits(raw, 0, 32), next: next } }
	mut target := chain_bits(raw, 0, 43)
	if format != 1 { target += base }
	return ChainedFixup{ target: target | (chain_bits(raw, 43, 8) << 56), next: next }
}

fn macho_chained(mut img Image, blob MachBlob) ! {
	check_range(&img.data, blob.offset, blob.size)!
	if blob.size < 28 { return error('truncated Mach-O chained fixup header') }
	base := blob.offset
	end := base + blob.size
	starts := checked_add(base, u64(read32(&img.data, base + 4)!))!
	imports_off := checked_add(base, u64(read32(&img.data, base + 8)!))!
	symbols := checked_add(base, u64(read32(&img.data, base + 12)!))!
	count := u64(read32(&img.data, base + 16)!)
	format := read32(&img.data, base + 20)!
	symbol_format := read32(&img.data, base + 24)!
	if symbol_format != 0 {
		return error('compressed chained-fixup symbol names are unsupported (as in upstream)')
	}
	entry_size := match format {
		1 { u64(4) }
		2 { u64(8) }
		3 { u64(16) }
		else { return error('unknown chained import format') }
	}
	if imports_off > end || count > (end - imports_off) / entry_size || symbols > end {
		return error('truncated chained import table')
	}
	mut imports := []ChainedImport{}
	for i in u64(0) .. count {
		p := imports_off + i * entry_size
		mut ordinal := i64(0)
		mut weak := false
		mut name_offset := u64(0)
		mut addend := i64(0)
		if format == 3 {
			word := read64(&img.data, p)!
			ordinal = i64(i16(word & 0xffff))
			weak = word & 0x10000 != 0
			name_offset = word >> 32
			addend = i64(read64(&img.data, p + 8)!)
		} else {
			word := read32(&img.data, p)!
			ordinal = i64(i8(word & 255))
			weak = word & 256 != 0
			name_offset = u64(word >> 9)
			if format == 2 { addend = i64(i32(read32(&img.data, p + 4)!)) }
		}
		if name_offset >= end - symbols {
			return error('chained import name offset is out of bounds')
		}
		name := cstring(&img.data, symbols + name_offset, end - symbols - name_offset)!
		imports << ChainedImport{ ordinal: ordinal, weak: weak, name: name, addend: addend }
	}
	parsed_imports := imports
	if starts > end || end - starts < 4 { return error('chained starts table is out of bounds') }
	segments := u64(read32(&img.data, starts)!)
	if segments > (end - starts - 4) / 4 { return error('truncated chained segment offsets') }
	mut budget := img.data.len / 8 + 1
	for i in u64(0) .. segments {
		delta := u64(read32(&img.data, starts + 4 + i * 4)!)
		if delta == 0 { continue }
		seg := checked_add(starts, delta)!
		if seg > end || end - seg < 22 { return error('truncated chained segment info') }
		segment_info_size := u64(read32(&img.data, seg)!)
		page_size := u64(read16(&img.data, seg + 4)!)
		pointer_format := read16(&img.data, seg + 6)!
		segment_offset := read64(&img.data, seg + 8)!
		pages := u64(read16(&img.data, seg + 20)!)
		if page_size == 0 || segment_info_size > end - seg || segment_info_size < 22 || pages > (segment_info_size - 22) / 2 {
			return error('invalid chained segment/page sizes')
		}
		stride := match pointer_format {
			2, 6 { u64(4) }
			1, 9, 12 { u64(8) }
			else { return error('unsupported chained pointer format') }
		}
		for page in u64(0) .. pages {
			page_start := read16(&img.data, seg + 22 + page * 2)!
			if page_start == 0xffff { continue }
			if page_start & 0x8000 != 0 {
				return error('multi-start chained pages are unsupported (as in upstream)')
			}
			page_va := checked_add(checked_add(img.image_base, segment_offset)!, page * page_size)!
			mut slot := checked_add(page_va, u64(page_start))!
			for {
				if budget <= 0 { return error('chained fixup count exceeds file-size budget') }
				budget--
				if slot < page_va || slot - page_va >= page_size || page_size - (slot - page_va) < 8 {
					return error('chained fixup leaves its page')
				}
				off := img.file_offset(slot) or { return error('chained fixup is not file-backed') }
				raw := read64(&img.data, off)!
				fix := decode_chain(raw, pointer_format, img.image_base)
				if fix.bind {
					if int(fix.ordinal) >= parsed_imports.len {
						return error('chained bind ordinal is out of range')
					}
					imp := &parsed_imports[int(fix.ordinal)]
					library := macho_library(&img, imp.ordinal)
					addend := imp.addend + fix.addend
					img.imports << Import{ name: imp.name.clone(), library: library.clone(), slot: slot, weak: imp.weak, addend: addend }
					img.relocations << Relocation{
						slot:    slot
						source:  .macho_chain
						kind:    u32(pointer_format)
						width:   8
						status:  .binding
						addend:  addend
						symbol:  imp.name.clone()
						library: library
					}
				} else {
					img.pointers << PointerSlot{ slot: slot, target: fix.target }
					img.relocations << Relocation{ slot: slot, source: .macho_chain, kind: u32(pointer_format), width: 8, status: .resolved, target: fix.target }
				}
				if fix.next == 0 { break }
				slot = checked_add(slot, fix.next * stride)!
			}
		}
	}
}
