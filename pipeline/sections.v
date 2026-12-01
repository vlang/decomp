// SPDX-License-Identifier: MIT
module pipeline

import encoding.utf8
import image
import math

pub struct SectionQuery {
pub:
	query    string
	category string
	cursor   int
	limit    int = 100
}

pub struct SectionRow {
pub:
	index              int
	name               string
	segment            string
	kind               string
	start              string
	end                string
	size               u64
	mapped             u64
	zero_fill          u64
	file_offset        string
	file_size          u64
	available_bytes    u64
	permissions        string
	mapped_permissions string
	relro              u64
	flags              string
}

pub struct SectionPage {
pub:
	rows  []SectionRow
	total int
}

pub struct SectionDetails {
pub:
	row            SectionRow
	first_mapped   string
	last_mapped    string
	mappings       []MemoryMapping
	mappings_total int
}

const section_mapping_preview = 32

struct SectionCoverage {
mut:
	parts       []MemoryMapping
	count       int
	first       u64
	last        u64
	mapped      u64
	zero_fill   u64
	relro       u64
	permissions string
}

fn has_section_address(format image.Format, section &image.Section) bool {
	if format == .elf && section.flags & 2 == 0 { return false }
	return section.size > 0 && section.size <= ~u64(0) - section.address
}

fn first_section_mapping(mappings &[]image.Mapping, start u64) int {
	// Image.finish verifies that mappings are sorted and do not overlap.
	mut lo := 0
	mut hi := mappings.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if (*mappings)[mid].va + (*mappings)[mid].size <= start {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

fn section_coverage(img &image.Image, section &image.Section, details bool) SectionCoverage {
	mut out := SectionCoverage{}
	if !has_section_address(img.format, section) { return out }
	end := section.address + section.size
	for i in first_section_mapping(&img.mappings, section.address) .. img.mappings.len {
		mapping := &img.mappings[i]
		if mapping.va >= end { break }
		start := math.max(section.address, mapping.va)
		stop := math.min(end, mapping.va + mapping.size)
		if start >= stop { continue }
		part_size := stop - start
		delta := start - mapping.va
		file_size := if delta < mapping.file_size {
			math.min(mapping.file_size - delta, part_size)
		} else {
			u64(0)
		}
		permissions := memory_permissions(mapping.readable, mapping.writable, mapping.executable)
		if out.count == 0 {
			out.first = start
			out.permissions = permissions.clone()
		} else if out.permissions != permissions {
			out.permissions = 'mixed'
		}
		out.last = stop - 1
		out.count++
		out.mapped += part_size
		out.zero_fill += part_size - file_size
		if mapping.relro { out.relro += part_size }
		if details && out.parts.len < section_mapping_preview {
			out.parts << MemoryMapping{
				start:       '0x${start:x}'
				end:         '0x${stop:x}'
				permissions: permissions
				file_offset: if file_size > 0 { mapping.file_offset + delta } else { u64(0) }
				file_size:   file_size
				zero_fill:   part_size - file_size
				relro:       mapping.relro
			}
		}
	}
	return out
}

fn section_row(img &image.Image, section &image.Section, index int, coverage &SectionCoverage) SectionRow {
	allocated := has_section_address(img.format, section)
	file_len := u64(img.data.len)
	available := if section.file_offset < file_len {
		math.min(section.file_size, file_len - section.file_offset)
	} else {
		u64(0)
	}
	return SectionRow{
		index:              index
		name:               section.name.clone()
		segment:            section.segment.clone()
		kind:               section.kind.str()
		start:              if allocated { '0x${section.address:x}' } else { '' }
		end:                if allocated { '0x${section.address + section.size:x}' } else { '' }
		size:               section.size
		mapped:             coverage.mapped
		zero_fill:          coverage.zero_fill
		file_offset:        if section.file_size > 0 { '0x${section.file_offset:x}' } else { '' }
		file_size:          section.file_size
		available_bytes:    available
		permissions:        memory_permissions(section.readable, section.writable, section.executable)
		mapped_permissions: coverage.permissions.clone()
		relro:              coverage.relro
		flags:              '0x${section.flags:x}'
	}
}

pub fn (s &Session) sections_page(query &SectionQuery) !SectionPage {
	if query.category !in ['', 'mapped', 'unmapped'] {
		return error('Section category must be mapped, unmapped, or empty.')
	}
	if query.cursor < 0 || query.limit < 1 || query.limit > 500 {
		return error('Invalid section cursor or limit (1..500).')
	}
	if query.query.len > 256 { return error('Filter sections with at most 256 bytes.') }
	needle := utf8.to_lower(query.query.trim_space())
	mut rows := []SectionRow{cap: query.limit}
	mut total := 0
	for index in 0 .. s.img.sections.len {
		section := &s.img.sections[index]
		if section.name == '' || section.size == 0 { continue }
		if needle != '' {
			matches_name := utf8.to_lower(section.name).contains(needle)
				|| utf8.to_lower(section.segment).contains(needle) || section.kind.str().contains(needle)
			if !matches_name && (!has_section_address(s.img.format, section) || !'0x${section.address:x}'.contains(needle)) {
				continue
			}
		}
		if query.category != '' || (total >= query.cursor && rows.len < query.limit) {
			coverage := section_coverage(&s.img, section, false)
			if query.category == 'mapped' && coverage.mapped == 0 { continue }
			if query.category == 'unmapped' && coverage.mapped > 0 { continue }
			if total >= query.cursor && rows.len < query.limit {
				rows << section_row(&s.img, section, index, &coverage)
			}
		}
		total++
	}
	return SectionPage{ rows: rows, total: total }
}

pub fn (s &Session) section_details(index int) !SectionDetails {
	if index < 0 || index >= s.img.sections.len { return error('Invalid section index.') }
	section := &s.img.sections[index]
	if section.name == '' || section.size == 0 { return error('No named section at this index.') }
	coverage := section_coverage(&s.img, section, true)
	return SectionDetails{
		row:            section_row(&s.img, section, index, &coverage)
		first_mapped:   if coverage.count > 0 { '0x${coverage.first:x}' } else { '' }
		last_mapped:    if coverage.count > 0 { '0x${coverage.last:x}' } else { '' }
		mappings:       coverage.parts
		mappings_total: coverage.count
	}
}
