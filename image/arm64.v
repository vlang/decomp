// SPDX-License-Identifier: MIT
// AArch64 import veneers and Windows ARM64 unwind ranges. Metadata is never executed.
module image

fn arm64_signed(value u32, bits int) i64 {
	return i64(i32(value << (32 - bits)) >> (32 - bits))
}

// Match the linked ADRP/LDR/[ADD]/BR sequence against an actual import slot.
// Both ELF PLT entries and Mach-O/PE import veneers use this sequence.
fn arm64_scan_stubs(mut img Image, address u64, size u64) {
	span := img.file_span(address) or { return }
	length := min_u64(size, u64(span.size))
	if length < 12 || address & 3 != 0 { return }
	mut slots := map[u64]int{}
	for index, imported in img.imports { if imported.slot != 0 { slots[imported.slot] = index } }
	if slots.len == 0 { return }
	for offset := u64(0); offset + 12 <= length; offset += 4 {
		pc := address + offset
		adrp := img.read_u32(pc) or { continue }
		if adrp & 0x9f000000 != 0x90000000 { continue }
		base_reg := adrp & 31
		load := img.read_u32(pc + 4) or { continue }
		if load & 0xffc00000 != 0xf9400000 || (load >> 5) & 31 != base_reg { continue }
		target_reg := load & 31
		page_delta := arm64_signed(((adrp >> 5) & 0x7ffff) << 2 | ((adrp >> 29) & 3), 21) * 4096
		page := (pc & ~u64(4095)) + u64(page_delta)
		slot := page + u64((load >> 10) & 0xfff) * 8
		index := slots[slot] or { continue }
		mut next := offset + 8
		mut word := img.read_u32(address + next) or { continue }
		if word & 0xffc00000 == 0x91000000 && word & 31 == base_reg && (word >> 5) & 31 == base_reg && base_reg != target_reg {
			next += 4
			if next + 4 > length { continue }
			word = img.read_u32(address + next) or { continue }
		}
		// PAC PLT veneers authenticate x17 before branching. Their instruction
		// remains explicit in the lifter; binding the import does not erase it.
		if word == 0xd503219f && target_reg == 17 {
			next += 4
			if next + 4 > length { continue }
			word = img.read_u32(address + next) or { continue }
		}
		if word & 0xfffffc1f != 0xd61f0000 || (word >> 5) & 31 != target_reg { continue }
		mut stub := pc
		if offset >= 4 {
			previous := img.read_u32(pc - 4) or { u32(0) }
			if previous in [u32(0xd503245f), 0xd503249f, 0xd50324df] { stub -= 4 }
		}
		img.import_stubs[stub] = slot
		if img.imports[index].stub == 0 { img.imports[index].stub = stub }
	}
}

// ARM64 .pdata entries are eight bytes, unlike the twelve-byte x64 records.
// https://learn.microsoft.com/cpp/build/arm64-exception-handling
fn pe_arm64_pdata(mut img Image, dir PeDirectory) ! {
	if dir.size % 8 != 0 || dir.size / 8 > u64(img.data.len / 8) {
		return error('invalid ARM64 PE exception table size')
	}
	for i in u64(0) .. dir.size / 8 {
		p := checked_add(dir.address, i * 8)!
		start := u64(pe_field(&img, p)!)
		word := pe_field(&img, p + 4)!
		if start == 0 || word == 0 { continue }
		if start & 3 != 0 { return error('unaligned ARM64 PE unwind function') }
		address := checked_add(img.image_base, start)!
		flag := word & 3
		mut length := u64(0)
		mut record := u64(0)
		mut depth := i32(-2147483648)
		mut handler := false
		mut parent := u64(0)
		if flag in [u32(1), 2] {
			length = u64((word >> 2) & 0x7ff) * 4
			depth = i32((word >> 23) & 0x1ff) * 16
		} else if flag == 3 {
			// Follow links only for the parent identity. Never treat their RVA as
			// xdata or infer the parent's function length for the jump island.
			mut linked := word
			mut seen := map[u32]bool{}
			for _ in 0 .. 64 {
				rva := linked & ~u32(3)
				if rva in seen { return error('cyclic ARM64 PE unwind link') }
				seen[rva] = true
				link := checked_add(img.image_base, u64(rva))!
				parent = checked_add(img.image_base, u64(pe_field(&img, link)!))!
				linked = pe_field(&img, link + 4)!
				if linked & 3 != 3 { break }
			}
			if linked & 3 == 3 { return error('excessive ARM64 PE unwind links') }
		} else {
			record = checked_add(img.image_base, u64(word))!
			header := pe_field(&img, record)!
			if (header >> 18) & 3 != 0 { return error('unsupported ARM64 PE unwind version') }
			length = u64(header & 0x3ffff) * 4
			mut scopes := u64((header >> 22) & 31)
			mut codes := u64((header >> 27) & 31)
			mut header_size := u64(4)
			if scopes == 0 && codes == 0 {
				extended := pe_field(&img, record + 4)!
				if extended >> 24 != 0 { return error('reserved ARM64 PE unwind header bits') }
				scopes = u64(extended & 0xffff)
				codes = u64((extended >> 16) & 0xff)
				header_size = 8
			}
			if header & (1 << 21) != 0 { scopes = 0 }
			body_size := header_size + 4 * (scopes + codes)
			span := img.file_span(record) or { return error('unmapped ARM64 PE unwind data') }
			if body_size > u64(span.size) { return error('truncated ARM64 PE unwind data') }
			handler = header & (1 << 20) != 0
			if handler {
				rva := pe_field(&img, checked_add(record, body_size)!)!
				if rva != 0 {
					img.add_function(checked_add(img.image_base, u64(rva))!, 0, '', 'exception_handler')
				}
			}
		}
		if length > 0 { _ = checked_add(address, length)! }
		if img.is_executable(address) {
			img.functions << FunctionHint{
				address:        address
				size:           length
				source:         'pdata'
				unwind_record:  record
				handler:        handler
				chained:        flag == 3
				chain_parent:   parent
				frame_at_start: flag == 2
				frame_depth:    depth
			}
		}
	}
}
