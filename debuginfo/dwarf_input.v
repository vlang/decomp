// Bounded normalization of ELF and Mach-O DWARF sections.
module debuginfo

import compress.zlib
import image

const max_debug_bytes = 256 * 1024 * 1024

struct DwarfInput {
mut:
	data     []u8
	sections map[string]Span
	arch     image.Arch
}

struct InflateSink {
	limit int
mut:
	data     []u8
	exceeded bool
}

fn collect_debug_bytes(chunk []u8, userdata voidptr) int {
	mut sink := unsafe { &InflateSink(userdata) }
	if chunk.len > sink.limit - sink.data.len {
		sink.exceeded = true
		return 0
	}
	sink.data << chunk
	return chunk.len
}

fn inflate_debug(data &[]u8, size u64) ![]u8 {
	if size > u64(max_debug_bytes) { return error('DWARF decompression exceeds 256 MiB bound') }
	mut sink := InflateSink{ limit: int(size) }
	zlib.decompress_with_callback(data.clone(), collect_debug_bytes, &sink)!
	if sink.exceeded || sink.data.len != int(size) {
		return error('compressed DWARF size disagrees with its header')
	}
	return sink.data
}

fn big_uint_at(file &[]u8, at int, width int) !u64 {
	if width < 1 || width > 8 || at < 0 || at > file.len || width > file.len - at {
		return error('truncated big-endian integer')
	}
	mut value := u64(0)
	for i in 0 .. width { value = (value << 8) | u64(file[at + i]) }
	return value
}

fn macho_debug_slice(file &[]u8, wanted image.Arch) !Span {
	magic := uint_at(file, 0, 4, file.len)!
	if magic == 0xfeedfacf { return Span{0, file.len} }
	if magic !in [u64(0xbebafeca), 0xbfbafeca] { return error('not a supported Mach-O file') }
	count := big_uint_at(file, 4, 4)!
	stride := if magic == 0xbfbafeca { 32 } else { 20 }
	if count > u64((file.len - 8) / stride) { return error('truncated Mach-O fat table') }
	cpu := if wanted == .aarch64 { u64(0x0100000c) } else { u64(0x01000007) }
	for i in 0 .. int(count) {
		at := 8 + i * stride
		if big_uint_at(file, at, 4)! != cpu { continue }
		offset := big_uint_at(file, at + 8, if stride == 32 { 8 } else { 4 })!
		size := big_uint_at(file, at + if stride == 32 { 16 } else { 12 }, if stride == 32 {
			8
		} else {
			4
		})!
		if offset > u64(file.len) || size > u64(file.len) - offset {
			return error('Mach-O slice extends outside file')
		}
		return Span{int(offset), int(offset + size)}
	}
	return error('Mach-O contains no matching architecture')
}

fn fixed_name(file &[]u8, at int, width int) !string {
	if at < 0 || at > file.len || width > file.len - at { return error('truncated section name') }
	mut end := at
	for end < at + width && file[end] != 0 { end++ }
	return file[at..end].bytestr()
}

fn macho_debug_sections(file &[]u8, arch image.Arch) !([]Section, string) {
	slice := macho_debug_slice(file, arch)!
	base := slice.start
	if slice.end - base < 32 || uint_at(file, base, 4, slice.end)! != 0xfeedfacf {
		return error('not little-endian Mach-O64')
	}
	cpu := uint_at(file, base + 4, 4, slice.end)!
	if cpu != if arch == .aarch64 { u64(0x0100000c) } else { u64(0x01000007) } {
		return error('Mach-O architecture mismatch')
	}
	count := uint_at(file, base + 16, 4, slice.end)!
	size := uint_at(file, base + 20, 4, slice.end)!
	if size > u64(slice.end - base - 32) { return error('truncated Mach-O commands') }
	end := base + 32 + int(size)
	mut at := base + 32
	mut sections := []Section{}
	mut uuid := ''
	for _ in u64(0) .. count {
		cmd := uint_at(file, at, 4, end)!
		length := uint_at(file, at + 4, 4, end)!
		if length < 8 || length > u64(end - at) { return error('invalid Mach-O command') }
		if cmd == 0x1b {
			if length < 24 { return error('truncated Mach-O UUID') }
			uuid = file[at + 8..at + 24].hex()
		} else if cmd == 0x19 {
			if length < 72 { return error('truncated Mach-O segment') }
			section_count := uint_at(file, at + 64, 4, end)!
			if section_count > (length - 72) / 80 { return error('truncated Mach-O sections') }
			for i in 0 .. int(section_count) {
				s := at + 72 + i * 80
				name := fixed_name(file, s, 16)!
				if !name.starts_with('__debug_') && !name.starts_with('__zdebug_') { continue }
				offset := uint_at(file, s + 48, 4, end)!
				bytes := uint_at(file, s + 40, 8, end)!
				if offset > u64(slice.end - base) || bytes > u64(slice.end - base) - offset {
					return error('DWARF section extends outside Mach-O slice')
				}
				canonical := if name == '__debug_str_offs' {
					'.debug_str_offsets'
				} else {
					'.' + name[2..]
				}
				sections << Section{ name: canonical, span: Span{base + int(offset), base + int(offset + bytes)} }
			}
		}
		at += int(length)
	}
	return sections, uuid
}

fn dwarf_input(file &[]u8, arch image.Arch) !DwarfInput {
	mut sections := []Section{}
	if file.len >= 4 && file[0] == 0x7f && file[1] == `E` {
		sections = elf_sections(file)!
	} else {
		found, _ := macho_debug_sections(file, arch)!
		sections = found.clone()
	}
	mut input := DwarfInput{ arch: arch }
	for section in sections {
		if !section.name.starts_with('.debug_') && !section.name.starts_with('.zdebug_') {
			continue
		}
		mut name := section.name.clone()
		mut bytes := file[section.span.start..section.span.end].clone()
		if name.starts_with('.zdebug_') {
			if bytes.len < 12 || bytes[..4].bytestr() != 'ZLIB' {
				return error('invalid GNU compressed DWARF header')
			}
			size := big_uint_at(&bytes, 4, 8)!
			payload := bytes[12..].clone()
			bytes = inflate_debug(&payload, size)!
			name = '.debug_' + name[8..]
		} else if section.flags & 0x800 != 0 {
			if bytes.len < 24 || uint_at(&bytes, 0, 4, bytes.len)! != 1 {
				return error('unsupported ELF DWARF compression (expected zlib)')
			}
			size := uint_at(&bytes, 8, 8, bytes.len)!
			payload := bytes[24..].clone()
			bytes = inflate_debug(&payload, size)!
		}
		if name.ends_with('.dwo') { name = name[..name.len - 4].clone() }
		if name in input.sections { return error('duplicate DWARF section ${name}') }
		if bytes.len > max_debug_bytes - input.data.len {
			return error('DWARF sections exceed 256 MiB bound')
		}
		start := input.data.len
		input.data << bytes
		input.sections[name.clone()] = Span{start, input.data.len}
	}
	return input
}
