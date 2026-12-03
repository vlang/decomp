// Optional debug companions are accepted only after an identity check.
module debuginfo

import hash.crc32
import image
import os

struct DebugLink {
	name string
	crc  u32
}

fn elf_debuglink(file &[]u8) ?DebugLink {
	sections := elf_sections(file) or { return none }
	for section in sections {
		if section.name != '.gnu_debuglink' { continue }
		name := string_at(file, section.span, 0)?
		// The standard stores a leaf name, followed by padding and a CRC32.
		if name.contains('/') || name.contains('\\') || name in ['.', '..'] { return none }
		at := section.span.start + ((name.len + 1 + 3) & ~3)
		crc := uint_at(file, at, 4, section.span.end) or { return none }
		return DebugLink{ name: name.clone(), crc: u32(crc) }
	}
	return none
}

fn elf_debug_identity(file &[]u8) ?string {
	sections := elf_sections(file) or { return none }
	for section in sections {
		if section.name != '.note.gnu.build-id' { continue }
		mut at := section.span.start
		for at < section.span.end {
			names := uint_at(file, at, 4, section.span.end) or { return none }
			size := uint_at(file, at + 4, 4, section.span.end) or { return none }
			kind := uint_at(file, at + 8, 4, section.span.end) or { return none }
			if names > u64(section.span.end - at - 12) { return none }
			start := at + 12 + int((names + 3) & ~u64(3))
			if start > section.span.end || size > u64(section.span.end - start) { return none }
			if kind == 3 && names >= 3 && file[at + 12..at + 15].bytestr() == 'GNU' && size > 0 {
				return file[start..start + int(size)].hex()
			}
			at = start + int((size + 3) & ~u64(3))
		}
	}
	return none
}

fn (mut info Info) load_split(input &DwarfInput, image_path &string) {
	mut notes := []string{}
	units := parse_units(input, &Unit{}, mut notes)
	mut loaded := map[string]bool{}
	for unit in units {
		if unit.dies.len == 0 { continue }
		name := string_attr(&input.data, &input.sections, &unit, 0, 0x76) or {
			string_attr(&input.data, &input.sections, &unit, 0, 0x2130) or { continue }
		}
		if name.len == 0 || unit.dwo_id == 0 { continue }
		comp_dir := string_attr(&input.data, &input.sections, &unit, 0, 0x1b) or { '' }
		mut paths := [os.join_path(os.dir(*image_path), name)]
		if os.is_abs_path(name) { paths.insert(0, name.clone()) }
		if comp_dir.len > 0 { paths << os.join_path(comp_dir, name) }
		mut found := false
		for path in paths {
			if path in loaded || !os.is_file(path) { continue }
			bytes := os.read_bytes(path) or { continue }
			mut companion := dwarf_input(&bytes, input.arch) or {
				info.notes << '${path}: ${err}: not used'
				continue
			}
			// Split units use the skeleton's relocated address table. Copy only
			// missing auxiliary sections, preserving the companion's own strings.
			for key in ['.debug_addr', '.debug_ranges', '.debug_rnglists'] {
				if key in companion.sections { continue }
				span := input.sections[key] or { continue }
				if span.end - span.start > max_debug_bytes - companion.data.len { continue }
				start := companion.data.len
				companion.data << input.data[span.start..span.end]
				companion.sections[key.clone()] = Span{start, companion.data.len}
			}
			mut split_notes := []string{}
			candidates := parse_units(&companion, &unit, mut split_notes)
			mut matched := false
			for candidate in candidates { if candidate.dwo_id == unit.dwo_id { matched = true } }
			if !matched {
				info.notes << '${path}: split DWARF identity differs: not used'
				continue
			}
			// A companion can contain type units but cannot contribute unrelated
			// compile units with a different identity.
			mut accepted := []Unit{}
			for candidate in candidates {
				if candidate.dwo_id == unit.dwo_id || candidate.unit_type in [u64(2), 6] {
					accepted << candidate.clone()
				}
			}
			joined := resolve_units(&companion, &accepted)
			collect_unit(&companion.data, &companion.sections, &joined, mut info)
			info.notes << split_notes.clone()
			loaded[path.clone()] = true
			found = true
			break
		}
		if !found {
			info.notes << 'split DWARF companion ${name} with identity 0x${unit.dwo_id:x} was not available'
		}
	}
	info.finish()
}

fn read_debug_file(bytes &[]u8, arch image.Arch, path &string) !Info {
	input := dwarf_input(bytes, arch)!
	mut info := read_dwarf_input(&input, &Unit{})!
	info.file = path.clone()
	info.load_split(&input, path)
	return info
}

fn load_dwarf(img &image.Image, path &string) Info {
	mut notes := []string{}
	if has_dwarf_for_arch(&img.data, img.arch) {
		mut local := read_debug_file(&img.data, img.arch, path) or {
			notes << 'DWARF not read: ${err}'
			Info{}
		}
		if local.source == .dwarf { return local }
	}
	if img.format == .macho {
		candidate := '${*path}.dSYM/Contents/Resources/DWARF/${os.base(*path)}'
		if os.is_file(candidate) {
			bytes := os.read_bytes(candidate) or { return Info{ notes: ['${candidate}: ${err}'] } }
			_, uuid := macho_debug_sections(&bytes, img.arch) or { return Info{ notes: ['${candidate}: ${err}: not used'] } }
			if img.build_id.len == 0 || uuid != img.build_id {
				return Info{ notes: ['${candidate}: dSYM UUID differs or is unavailable: not used'] }
			}
			return read_debug_file(&bytes, img.arch, &candidate) or { Info{ notes: ['${candidate}: ${err}'] } }
		}
		return Info{ notes: notes }
	}
	if img.format != .elf { return Info{} }
	mut paths := []string{}
	link := elf_debuglink(&img.data) or { DebugLink{} }
	if link.name.len > 0 {
		paths << os.join_path(os.dir(*path), link.name)
		paths << os.join_path(os.dir(*path), '.debug', link.name)
		absolute := os.real_path(*path)
		paths << os.join_path('/usr/lib/debug', os.dir(absolute).trim_left('/'), link.name)
	}
	if img.build_id.len >= 3 {
		paths << os.join_path('/usr/lib/debug/.build-id', img.build_id[..2], img.build_id[2..] + '.debug')
	}
	for candidate in paths {
		if !os.is_file(candidate) { continue }
		bytes := os.read_bytes(candidate) or {
			notes << '${candidate}: ${err}'
			continue
		}
		if bytes.len < 20 || (uint_at(&bytes, 18, 2, bytes.len) or { 0 }) != if img.arch == .aarch64 {
			u64(183)
		} else {
			u64(62)
		} {
			notes << '${candidate}: debug architecture differs: not used'
			continue
		}
		by_link := link.name.len > 0 && os.base(candidate.clone()) == link.name
		id := elf_debug_identity(&bytes) or { '' }
		if (by_link && crc32.sum(bytes.clone()) != link.crc) || (!by_link && (id.len == 0 || id != img.build_id)) || (id.len > 0 && img.build_id.len > 0 && id != img.build_id) {
			notes << '${candidate}: debug CRC or build ID differs: not used'
			continue
		}
		mut info := read_debug_file(&bytes, img.arch, &candidate) or {
			notes << '${candidate}: ${err}: not used'
			continue
		}
		info.notes << notes.clone()
		return info
	}
	return Info{ notes: notes }
}
