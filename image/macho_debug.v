// SPDX-License-Identifier: MIT
module image

// dSYM files contain no executable mappings. Read only their raw DWARF sections
// and select the slice identified by the executable's CPU and LC_UUID.
pub fn dsym_sections(file &[]u8, arch Arch, uuid &string) ![]Section {
	if uuid.len != 32 { return error('executable has no Mach-O UUID') }
	cpu := if arch == .aarch64 { u32(0x0100000c) } else { u32(0x01000007) }
	magic := read32(file, 0)!
	if magic == 0xfeedfacf {
		return dsym_slice_sections(file, FileSpan{ size: file.len }, cpu, uuid)
	}
	count, stride := macho_fat_table(file, magic)!
	for i in u64(0) .. count {
		p := 8 + i * stride
		if read_be32(file, p)! != cpu { continue }
		slice := macho_fat_slice(file, p, stride)!
		sections := dsym_slice_sections(file, slice, cpu, uuid) or { continue }
		return sections
	}
	return error('dSYM has no slice matching the executable CPU and UUID')
}

fn dsym_slice_sections(file &[]u8, slice FileSpan, cpu u32, uuid &string) ![]Section {
	if slice.size < 32 { return error('truncated Mach-O dSYM header') }
	base := u64(slice.offset)
	if read32(file, base)! != 0xfeedfacf || read32(file, base + 4)! != cpu || read32(file, base + 12)! != 0xa {
		return error('Mach-O dSYM architecture or file type mismatch')
	}
	count := read32(file, base + 16)!
	length := u64(read32(file, base + 20)!)
	if length > u64(slice.size) - 32 { return error('truncated dSYM load commands') }
	mut pos := base + 32
	end := pos + length
	mut matched := false
	mut sections := []Section{}
	for _ in u32(0) .. count {
		if end - pos < 8 { return error('truncated dSYM load command') }
		cmd := read32(file, pos)!
		size := u64(read32(file, pos + 4)!)
		if size < 8 || size > end - pos { return error('invalid dSYM load command size') }
		if cmd == 0x1b {
			if size < 24 { return error('truncated dSYM UUID') }
			if file[int(pos + 8)..int(pos + 24)].hex() != *uuid {
				return error('dSYM UUID mismatch')
			}
			matched = true
		} else if cmd == 0x19 {
			read_dsym_segment(file, slice, pos, size, mut sections)!
		}
		pos += size
	}
	if !matched { return error('dSYM UUID missing') }
	return sections
}

fn read_dsym_segment(file &[]u8, slice FileSpan, pos u64, size u64, mut sections []Section) ! {
	if size < 72 { return error('truncated dSYM segment command') }
	if fixed_string(file, pos + 8, 16)! != '__DWARF' { return }
	count := u64(read32(file, pos + 64)!)
	if count > (size - 72) / 80 { return error('truncated dSYM section table') }
	for j in u64(0) .. count {
		p := pos + 72 + j * 80
		name := fixed_string(file, p, 16)!
		if !name.starts_with('__debug_') { continue }
		length := read64(file, p + 40)!
		off := u64(read32(file, p + 48)!)
		if off > u64(slice.size) || length > u64(slice.size) - off {
			return error('dSYM section leaves its Mach-O slice')
		}
		sections << Section{ name: name.clone(), file_offset: u64(slice.offset) + off, file_size: length }
	}
}
