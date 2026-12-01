// Toolset identification and component-aware file selection from fd-libid/toolset.rs.
module libid

import image

pub struct Toolset implements IClone {
pub:
	family       string
	builds       []u32
	linker_major u8
	linker_minor u8
	has_linker   bool
}

pub fn (t &Toolset) describe() string {
	mut text := t.family.clone()
	if t.has_linker { text += ' linker ${t.linker_major}.${t.linker_minor}' }
	if t.builds.len > 0 {
		mut values := []string{cap: t.builds.len}
		for value in t.builds { values << value.str() }
		text += ', Rich builds ' + values.join(' ')
	}
	return text
}

pub fn identify_toolset(img &image.Image) Toolset {
	fallback := Toolset{ family: if img.arch == .aarch64 { 'gnu-arm64' } else { 'gnu' } }
	if img.format != .pe {
		return fallback
	}
	pe := raw_u32(&img.data, 0x3c) or { return fallback }
	has_linker := u64(pe) + 28 <= u64(img.data.len)
	major := if has_linker { img.data[int(pe) + 26] } else { u8(0) }
	minor := if has_linker { img.data[int(pe) + 27] } else { u8(0) }
	builds := rich_builds(&img.data, u64(pe))
	msvc := builds.len > 0 || (has_linker && major >= 14)
	return Toolset{
		family:       if img.arch == .aarch64 {
			if msvc { 'msvc-arm64' } else { 'gnu-arm64' }
		} else if msvc {
			'msvc'
		} else {
			'gnu'
		}
		builds:       builds
		has_linker:   has_linker
		linker_major: major
		linker_minor: minor
	}
}

fn raw_u32(data &[]u8, at u64) ?u32 {
	if at > u64(data.len) || u64(data.len) - at < 4 { return none }
	mut value := u32(0)
	for i in 0 .. 4 { value |= u32((*data)[int(at) + i]) << (8 * i) }
	return value
}

pub fn rich_builds(data &[]u8, pe u64) []u32 {
	end := if pe < u64(data.len) { int(pe) } else { data.len }
	mut rich := -1
	if end >= 8 {
		for i := end - 8; i >= 0; i-- {
			if (*data)[i] == `R` && (*data)[i + 1] == `i` && (*data)[i + 2] == `c` && (*data)[i + 3] == `h` {
				rich = i
				break
			}
		}
	}
	if rich < 0 { return []u32{} }
	key := raw_u32(data, u64(rich + 4)) or { return []u32{} }
	mut builds := []u32{}
	mut at := rich
	for at >= 8 {
		at -= 8
		id := (raw_u32(data, u64(at)) or { break }) ^ key
		if id == 0x536e6144 { break }
		if id != 0 && id >> 16 != 0 { builds << id & 0xffff }
	}
	builds.sort()
	return unique_u32(&builds)
}

pub enum SelectionRule {
	builds
	version
	best
}

pub fn (r SelectionRule) exact() bool { return r in [.builds, .version] }

pub fn (r SelectionRule) describe() string {
	return match r {
		.builds { 'the Rich header names the build of its library objects' }
		.version { 'its toolset is the linker version' }
		.best { 'toolset unknown or without a file: the file of its component that names the most' }
	}
}

pub struct SelectedFile {
pub:
	file  int
	rule  SelectionRule
	group u16
}

pub struct Selection {
pub mut:
	files []SelectedFile
}

pub fn select_files(files &[]SigFile, toolset &Toolset) Selection {
	mut metas := []Meta{cap: files.len}
	for file in files { metas << file.meta.clone() }
	return select_metadata(&metas, toolset)
}

pub fn select_metadata(files &[]Meta, toolset &Toolset) Selection {
	mut out := Selection{}
	select_into(files, toolset, mut out)
	return out
}

fn select_into(files &[]Meta, toolset &Toolset, mut out Selection) {
	mut all_components := []string{}
	for meta in files {
		if meta.family == toolset.family { all_components << meta.component.clone() }
	}
	components := sorted_unique(&all_components)
	for group, component in components {
		mut members := []int{}
		mut by_build := []int{}
		mut by_version := []int{}
		for i in 0 .. files.len {
			meta := &(*files)[i]
			if meta.family != toolset.family || meta.component != component { continue }
			members << i
			for build in meta.builds {
				part := build.all_after_last('.')
				if decimal(&part) && part.u32() in toolset.builds {
					by_build << i
					break
				}
			}
			v := '${toolset.linker_major}.${toolset.linker_minor}'
			if toolset.has_linker && (v in meta.toolsets || (meta.component == 'ucrt' && v in meta.linked)) {
				by_version << i
			}
		}
		if by_build.len > 0 {
			for index in by_build {
				out.files << SelectedFile{ file: index, rule: .builds, group: u16(group) }
			}
		} else if by_version.len > 0 {
			for index in by_version {
				out.files << SelectedFile{ file: index, rule: .version, group: u16(group) }
			}
		} else {
			for index in members {
				out.files << SelectedFile{ file: index, rule: .best, group: u16(group) }
			}
		}
	}
}
