// SPDX-License-Identifier: MIT
module pipeline

import encoding.utf8
import image
import math

pub struct RelocationQuery {
pub:
	query    string
	category string
	cursor   int
	limit    int = 100
}

pub struct RelocationRow {
pub:
	index           int
	address         string
	mapped          bool
	source          string
	type_name       string @[json: 'type']
	type_id         ?u32   @[json_null]
	status          string
	width           u64
	file_offset     string
	original_bytes  string
	addend          ?i64 @[json_null]
	symbol          string
	library         string
	target          string
	target_location LocationMatch
}

pub struct RelocationPage {
pub:
	rows  []RelocationRow
	total int
}

const relocation_preview_size = 16

fn (s &Session) relocation_row(index int, entry &image.Relocation, address string, type_name string) RelocationRow {
	span := s.img.file_span(entry.slot)
	offset := if at := span { '0x${at.offset:x}' } else { '' }
	mut bytes := ''
	if at := span {
		size := int(math.min(entry.width, u64(math.min(at.size, relocation_preview_size))))
		if size > 0 { bytes = s.img.data[at.offset..at.offset + size].hex() }
	}
	empty := ''
	target_location := if target := entry.target {
		s.location_at(target, &empty) or { LocationMatch{} }
	} else {
		LocationMatch{}
	}
	return RelocationRow{
		index:           index
		address:         address
		mapped:          s.img.mapping_at(entry.slot) != none
		source:          entry.source.label()
		type_name:       type_name
		type_id:         if entry.source == .elf_relr { none } else { ?u32(entry.kind) }
		status:          entry.status.str()
		width:           entry.width
		file_offset:     offset
		original_bytes:  bytes
		addend:          entry.addend
		symbol:          entry.symbol.clone()
		library:         entry.library.clone()
		target:          if target := entry.target { '0x${target:x}' } else { '' }
		target_location: target_location
	}
}

pub fn (s &Session) relocations_page(query &RelocationQuery) !RelocationPage {
	if query.category !in ['', 'resolved', 'binding', 'other'] {
		return error('Relocation category must be resolved, binding, other, or empty.')
	}
	if query.cursor < 0 || query.limit < 1 || query.limit > 500 {
		return error('Invalid relocation cursor or limit (1..500).')
	}
	if query.query.len > 256 { return error('Filter relocations with at most 256 bytes.') }
	needle := utf8.to_lower(query.query.trim_space())
	mut rows := []RelocationRow{cap: query.limit}
	mut total := 0
	for index in 0 .. s.img.relocations.len {
		entry := &s.img.relocations[index]
		category := match entry.status {
			.resolved, .resolver { 'resolved' }
			.binding { 'binding' }
			else { 'other' }
		}
		if query.category != '' && query.category != category { continue }
		if needle != '' || (total >= query.cursor && rows.len < query.limit) {
			address := '0x${entry.slot:x}'
			typ := entry.type_name(s.img.arch)
			if needle != '' {
				fields := [address.clone(), typ.clone(), entry.source.label(), entry.status.str(),
					entry.symbol.clone(), entry.library.clone()]
				if !fields.any(utf8.to_lower(it).contains(needle)) { continue }
			}
			if total >= query.cursor && rows.len < query.limit {
				rows << s.relocation_row(index, entry, address, typ)
			}
		}
		total++
	}
	return RelocationPage{ rows: rows, total: total }
}
