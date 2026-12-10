// SPDX-License-Identifier: MIT
module debuginfo

#flag -lz
#include "@VMODROOT/debuginfo/dwarf_compression.h"

fn C.fd_inflate_debug(&u8, u32, &u8, u32) int

const max_unpacked_debug_size = 512 * 1024 * 1024

fn append_debug_section(file &[]u8, section &Section, legacy bool, mut unpacked []u8) ! {
	mut r := DwarfReader{ at: section.span.start, end: section.span.end }
	mut size := u64(0)
	if legacy {
		if r.unsigned(file, 4)! != 0x42494c5a {
			return error('invalid GNU DWARF compression header')
		}
		for _ in 0 .. 8 { size = (size << 8) | r.unsigned(file, 1)! }
	} else {
		kind := r.unsigned(file, 4)!
		if kind != 1 { return error('unsupported compression type ${kind} for ${section.name}') }
		if r.unsigned(file, 4)! != 0 { return error('invalid ELF DWARF compression header') }
		size = r.unsigned(file, 8)!
		r.skip(8)!
	}
	if size > u64(max_unpacked_debug_size - unpacked.len) || r.at >= r.end {
		return error('invalid uncompressed size for ${section.name}')
	}
	mut output := []u8{len: int(size) + 1}
	valid := unsafe { C.fd_inflate_debug(output.data, u32(size), &file[r.at], u32(r.end - r.at)) }
	if valid == 0 { return error('invalid zlib stream for ${section.name}') }
	unpacked << output[..int(size)]
}
