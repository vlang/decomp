// SPDX-License-Identifier: MIT
module pipeline

import math

struct MemorySearchPosition {
	address u64
	file    bool
}

fn (p MemorySearchPosition) before(other MemorySearchPosition) bool {
	if p.file != other.file { return !p.file }
	return p.address < other.address
}

fn memory_search_position(text &string, default_file bool) !MemorySearchPosition {
	value := text.trim_space()
	if value.starts_with('file:') {
		offset := value[5..].trim_space()
		if offset == '' { return error('Enter a file offset after file:.') }
		return MemorySearchPosition{ address: memory_bound_address(&offset, 0)!, file: true }
	}
	if value.starts_with('va:') {
		address := value[3..].trim_space()
		if address == '' { return error('Enter a virtual address after va:.') }
		return MemorySearchPosition{ address: memory_bound_address(&address, 0)! }
	}
	return MemorySearchPosition{ address: memory_bound_address(&value, 0)!, file: default_file }
}

struct MemorySearchCoordinates {
	start  ?MemorySearchPosition
	end    ?MemorySearchPosition
	resume ?MemorySearchPosition
	origin ?MemorySearchPosition
}

fn memory_search_coordinates(query &MemorySearch, origin &string, default_file bool) !MemorySearchCoordinates {
	start := if query.start.trim_space() == '' {
		none
	} else {
		memory_search_position(&query.start, default_file)!
	}
	end := if query.end.trim_space() == '' {
		none
	} else {
		memory_search_position(&query.end, default_file)!
	}
	resume := if query.resume.trim_space() == '' || *origin != '' {
		none
	} else {
		memory_search_position(&query.resume, default_file)!
	}
	if lower := start {
		if upper := end {
			if !lower.before(upper) {
				return error('The start address must be less than the end address.')
			}
		}
	}
	if next := resume {
		if lower := start {
			if next.before(lower) { return error('The continuation is outside the address range.') }
		}
		if upper := end {
			if !next.before(upper) {
				return error('The continuation is outside the address range.')
			}
		}
	}
	return MemorySearchCoordinates{
		start:  start
		end:    end
		resume: resume
		origin: if *origin == '' { none } else { memory_search_position(origin, default_file)! }
	}
}

fn (coordinates &MemorySearchCoordinates) for_space(query &MemorySearch, file bool, backward bool, limit int) ?MemorySearch {
	mut start := ''
	mut end := ''
	mut resume := ''
	if lower := coordinates.start {
		if lower.file && !file { return none }
		if lower.file == file { start = '0x${lower.address:x}' }
	}
	if upper := coordinates.end {
		if (!upper.file && file) || (upper.file == file && upper.address == 0) { return none }
		if upper.file == file { end = '0x${upper.address:x}' }
	}
	if next := coordinates.resume {
		if next.file && !file { return none }
		if next.file == file { resume = '0x${next.address:x}' }
	}
	if cursor := coordinates.origin {
		if cursor.file != file && (if backward { file } else { !file }) { return none }
	}
	ranges := query.selection_ranges.filter(it.file == file)
	if query.selection_ranges.len > 0 && ranges.len == 0 { return none }
	return MemorySearch{
		pattern:          query.pattern.clone()
		encoding:         query.encoding.clone()
		start:            start
		end:              end
		resume:           resume
		limit:            limit
		stop_at_limit:    query.stop_at_limit
		alignment:        query.alignment
		width:            query.width
		unsigned:         query.unsigned
		byte_order:       query.byte_order.clone()
		ignore_case:      query.ignore_case
		escape_sequences: query.escape_sequences
		code_types:       query.code_types.clone()
		selection_ranges: ranges
		include_context:  query.include_context
	}
}

pub fn (s &Session) find_memory_at(query &MemorySearch, origin string, backward bool) !MemorySearchResults {
	if origin.trim_space() == '' { return error('Memory find requires a starting address.') }
	return s.search_memory_regions(query, &origin, backward)
}

fn (s &Session) search_memory_regions(query &MemorySearch, origin &string, backward bool) !MemorySearchResults {
	if query.regions.len == 0 && query.selection_ranges.all(!it.file)
		&& !query.start.contains(':') && !query.end.contains(':') && !query.resume.contains(':')
		&& !origin.contains(':') {
		cursor := if *origin == '' { none } else { ?u64(memory_bound_address(origin, 0)!) }
		return s.scan_memory_space(query, cursor, backward, false)
	}
	for region in query.regions {
		if region !in ['loaded', 'file'] { return error('Memory regions must be loaded or file.') }
	}
	loaded := query.regions.len == 0 || 'loaded' in query.regions
	file_enabled := 'file' in query.regions
	coordinates := memory_search_coordinates(query, origin, file_enabled && !loaded)!
	mut matches := []MemoryBytes{}
	for file in (if backward { [true, false] } else { [false, true] }) {
		if (file && !file_enabled) || (!file && !loaded) { continue }
		remaining := query.limit - matches.len
		space := coordinates.for_space(query, file, backward, if *origin == '' {
			math.max(1, remaining)
		} else {
			1
		}) or { continue }
		cursor := if position := coordinates.origin {
			if position.file == file {
				?u64(position.address)
			} else if backward {
				?u64(~u64(0))
			} else {
				none
			}
		} else {
			none
		}
		page := s.scan_memory_space(&space, cursor, backward && cursor != none, file)!
		if *origin != '' {
			if page.matches.len > 0 { return MemorySearchResults{ matches: page.matches } }
			continue
		}
		if remaining == 0 && page.matches.len > 0 {
			return MemorySearchResults{ matches: matches, next: page.matches[0].address.clone() }
		}
		for i in 0 .. page.matches.len {
			matches << clone_memory_search_hit(&page.matches[i])
		}
		if page.limit_reached {
			return MemorySearchResults{ matches: matches, limit_reached: true }
		}
		if page.next != '' {
			return MemorySearchResults{ matches: matches, next: page.next.clone() }
		}
	}
	return MemorySearchResults{ matches: matches }
}

fn clone_memory_search_hit(hit &MemoryBytes) MemoryBytes {
	context := if current := hit.context {
		MemoryMatchContext{
			label:        current.label.clone()
			kind:         current.kind.clone()
			unit:         current.unit.clone()
			unit_address: current.unit_address.clone()
		}
	} else {
		none
	}
	return MemoryBytes{
		address: hit.address.clone()
		length:  hit.length
		hex:     hit.hex.clone()
		value:   hit.value.clone()
		context: context
	}
}

fn qualify_file_matches(result &MemorySearchResults, include_context bool) MemorySearchResults {
	mut matches := []MemoryBytes{cap: result.matches.len}
	for i in 0 .. result.matches.len {
		hit := &result.matches[i]
		matches << MemoryBytes{
			address: 'file:${hit.address}'
			length:  hit.length
			hex:     hit.hex.clone()
			value:   hit.value.clone()
			context: if include_context {
				MemoryMatchContext{ kind: 'undefined', unit: 'Unmapped file data' }
			} else {
				none
			}
		}
	}
	return MemorySearchResults{
		matches:       matches
		next:          if result.next == '' { '' } else { 'file:${result.next}' }
		limit_reached: result.limit_reached
	}
}
