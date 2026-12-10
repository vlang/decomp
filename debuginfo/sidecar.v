// SPDX-License-Identifier: MIT
module debuginfo

import hash.crc32
import image
import os

struct ElfDebugFile {
	path     string
	checksum ?u32
}

fn elf_debug_link(file &[]u8, sections &[]Section) ?(string, u32) {
	for section in sections {
		if section.name != '.gnu_debuglink' { continue }
		mut r := DwarfReader{ at: section.span.start, end: section.span.end }
		name := r.cstring(file) or { return none }
		leaf := file[name.start..name.end].bytestr()
		if leaf.len == 0 || leaf in ['.', '..'] || leaf.contains_any('/\\') { return none }
		offset := (r.at - section.span.start + 3) & ~3
		crc := uint_at(file, section.span.start + offset, 4, section.span.end) or { return none }
		return leaf, u32(crc)
	}
	return none
}

fn elf_debug_build_id(file &[]u8, sections &[]Section) ?string {
	for section in sections {
		if section.name != '.note.gnu.build-id' { continue }
		mut r := DwarfReader{ at: section.span.start, end: section.span.end }
		for r.at < r.end {
			namesz := r.unsigned(file, 4) or { return none }
			descsz := r.unsigned(file, 4) or { return none }
			kind := r.unsigned(file, 4) or { return none }
			name := r.skip((namesz + 3) & ~u64(3)) or { return none }
			desc := r.skip((descsz + 3) & ~u64(3)) or { return none }
			if kind == 3 && namesz == 4 && descsz > 0 && file[name.start..name.end] == [
				u8(71),
				78,
				85,
				0,
			] {
				return file[desc.start..desc.start + int(descsz)].hex()
			}
		}
	}
	return none
}

fn load_elf_debug(img &image.Image, path &string) Info {
	mut notes := []string{}
	sections := elf_sections(&img.data) or { return Info{} }
	for section in sections {
		if section.name !in ['.debug_info', '.zdebug_info'] || section.span.end <= section.span.start {
			continue
		}
		mut info := read_elf_dwarf(&img.data, path) or {
			notes << 'DWARF not read: ${err}'
			break
		}
		info.file = path.clone()
		return info
	}
	dir := os.dir(os.abs_path(*path))
	mut paths := []ElfDebugFile{}
	if leaf, crc := elf_debug_link(&img.data, &sections) {
		for candidate in [os.join_path(dir, leaf), os.join_path(dir, '.debug', leaf),
			os.join_path('/usr/lib/debug', dir.trim_left('/'), leaf)] {
			paths << ElfDebugFile{ path: candidate.clone(), checksum: crc }
		}
	}
	build_id := if img.build_id.len > 0 {
		img.build_id.clone()
	} else {
		elf_debug_build_id(&img.data, &sections) or { '' }
	}
	if build_id.len > 2 {
		subdir := build_id[..2].clone()
		leaf := build_id[2..] + '.debug'
		paths << ElfDebugFile{ path: os.join_path('/usr/lib/debug/.build-id', subdir, leaf) }
	}
	for candidate in paths {
		if !os.is_file(candidate.path) { continue }
		data := os.read_bytes(candidate.path) or {
			notes << '${candidate.path}: ${err}'
			continue
		}
		if !matches_elf_debug(&data, &img.data, &candidate, &build_id) {
			notes << '${candidate.path}: ELF debug identity mismatch'
			continue
		}
		mut info := read_elf_dwarf(&data, path) or {
			notes << '${candidate.path}: ${err}'
			continue
		}
		info.file = candidate.path.clone()
		info.notes << notes
		return info
	}
	return Info{ notes: notes }
}

fn matches_elf_debug(file &[]u8, executable &[]u8, candidate &ElfDebugFile, build_id &string) bool {
	if file.len < 20 || executable.len < 20 || file[18..20] != executable[18..20] { return false }
	if checksum := candidate.checksum { return crc32.sum(*file) == checksum }
	sections := elf_sections(file) or { return false }
	identity := elf_debug_build_id(file, &sections) or { return false }
	return identity == *build_id
}

fn load_macho_debug(img &image.Image, path &string) Info {
	mut notes := []string{}
	mut sections := map[string]Span{}
	for section in img.sections {
		if section.segment != '__DWARF' || section.file_offset > u64(img.data.len)
			|| section.file_size > u64(img.data.len) - section.file_offset || !section.name.starts_with('__debug_') {
			continue
		}
		sections[macho_debug_name(&section.name)] = Span{int(section.file_offset), int(section.file_offset + section.file_size)}
	}
	if '.debug_info' in sections {
		if mut info := read_debug_sections(&img.data, &sections) {
			info.file = path.clone()
			return info
		} else {
			notes << 'DWARF not read: ${err}'
		}
	}
	sidecar := os.join_path(*path + '.dSYM', 'Contents', 'Resources', 'DWARF', os.file_name(*path))
	if os.is_file(sidecar) {
		mut info := read_dsym(&sidecar, img.arch, &img.build_id) or {
			notes << '${sidecar}: ${err}'
			return Info{ notes: notes }
		}
		info.file = sidecar.clone()
		info.notes << notes
		return info
	}
	return Info{ notes: notes }
}

fn read_dsym(path &string, arch image.Arch, uuid &string) !Info {
	data := os.read_bytes(*path)!
	extracted := image.dsym_sections(&data, arch, uuid)!
	mut spans := map[string]Span{}
	for section in extracted {
		spans[macho_debug_name(&section.name)] = Span{int(section.file_offset), int(section.file_offset + section.file_size)}
	}
	return read_debug_sections(&data, &spans)
}

fn macho_debug_name(name &string) string {
	// Mach-O section names are limited to 16 bytes.
	return if *name == '__debug_str_offs' { '.debug_str_offsets' } else { '.' + (*name)[2..] }
}
