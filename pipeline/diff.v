// SPDX-License-Identifier: MIT
module pipeline

import image

pub struct DiffOptions {
pub:
	relative            bool
	window              bool
	address             u64
	length              u64
	max_ranges          int = 1000
	references          bool
	stack_references    bool
	register_references bool
	instructions        bool
}

pub struct DiffImage {
pub:
	format       string
	architecture string
	abi          string
	image_base   string
	entry        string
	origin       string
}

pub struct DiffMappingSide implements IClone {
pub:
	address     string
	permissions string
	backing     string
	file_offset ?string @[json_null]
	relro       bool
}

pub struct DiffMappingChange implements IClone {
pub:
	start  string
	length u64
	status string
	before ?DiffMappingSide @[json_null]
	after  ?DiffMappingSide @[json_null]
}

pub struct DiffByteRange implements IClone {
pub:
	start          string
	length         u64
	before_address string
	after_address  string
	before_hex     string
	after_hex      string
}

pub struct ProgramDiff {
pub:
	before              DiffImage
	after               DiffImage
	coordinates         string
	start               string
	end                 string
	compared_bytes      u64
	changed_bytes       u64
	added_bytes         u64
	removed_bytes       u64
	omitted_byte_ranges u64
	byte_ranges         []DiffByteRange
	mappings            []DiffMappingChange
	metadata            []DiffMetadataChange
	references          ?ReferenceDiff
	instructions        ?InstructionDiff
pub mut:
	before_file string
	after_file  string
	project     ?ProjectDiff
	data        ?DataUnitDiff
}

struct DiffSpan {
	start       u64
	end         u64
	file_offset u64
	backed      bool
	permissions u8
	relro       bool
}

fn diff_address(address u64) string { return '0x${address:x}' }

fn diff_address_relative(address u64, origin u64) string {
	if address < origin { return '-0x${origin - address:x}' }
	return diff_address(address - origin)
}

fn diff_origin(img &image.Image, relative bool) u64 {
	if !relative || img.mappings.len == 0 { return 0 }
	// The loader returns mappings in address order. Empty PE headers can
	// have a zero-length mapping and should not set the comparison origin.
	for mapping in img.mappings {
		if mapping.size > 0 { return mapping.va }
	}
	return 0
}

fn diff_image(img &image.Image, origin u64) DiffImage {
	return DiffImage{ format: img.format.str(), architecture: img.arch.str(), abi: img.abi.str(), image_base: diff_address(img.image_base), entry: diff_address(img.entry), origin: diff_address(origin) }
}

fn diff_spans(img &image.Image, origin u64, start u64, end u64) ![]DiffSpan {
	mut spans := []DiffSpan{cap: img.mappings.len * 2}
	for mapping in img.mappings {
		if mapping.size == 0 { continue }
		if mapping.va < origin || mapping.size > ~u64(0) - mapping.va || mapping.file_size > mapping.size {
			return error('invalid mapping at ${diff_address(mapping.va)}')
		}
		base := mapping.va - origin
		first := if base > start { base } else { start }
		last := if base + mapping.size < end { base + mapping.size } else { end }
		if first >= last { continue }
		permissions := (u8(mapping.readable) << 2) | (u8(mapping.writable) << 1) | u8(mapping.executable)
		boundary := base + mapping.file_size
		if first < boundary {
			stop := if boundary < last { boundary } else { last }
			skip := first - base
			bytes := u64(img.data.len)
			if mapping.file_offset > bytes || skip > bytes - mapping.file_offset || stop - first > bytes - mapping.file_offset - skip {
				return error('truncated file backing at ${diff_address(origin + first)}')
			}
			spans << DiffSpan{ start: first, end: stop, file_offset: mapping.file_offset + skip, backed: true, permissions: permissions, relro: mapping.relro }
		}
		if boundary < last {
			zero_start := if first > boundary { first } else { boundary }
			spans << DiffSpan{ start: zero_start, end: last, permissions: permissions, relro: mapping.relro }
		}
	}
	return spans
}

fn diff_span_at(spans &[]DiffSpan, start u64, cursor int) (DiffSpan, int) {
	mut i := cursor
	for i < spans.len && spans[i].end <= start { i++ }
	if i < spans.len && spans[i].start <= start { return spans[i], i }
	return DiffSpan{}, i
}

fn (span DiffSpan) offset_at(start u64) u64 {
	return if span.backed { span.file_offset + (start - span.start) } else { u64(0) }
}

fn (span DiffSpan) side_at(origin u64, start u64) ?DiffMappingSide {
	if span.end == 0 { return none }
	return DiffMappingSide{
		address:     diff_address(origin + start)
		permissions: memory_permissions(span.permissions & 4 != 0, span.permissions & 2 != 0, span.permissions & 1 != 0)
		backing:     if span.backed { 'file' } else { 'zero_fill' }
		file_offset: if span.backed { diff_address(span.offset_at(start)) } else { none }
		relro:       span.relro
	}
}

fn (span DiffSpan) same_mapping_at(other DiffSpan, start u64) bool {
	return span.permissions == other.permissions && span.relro == other.relro && span.backed == other.backed && span.offset_at(start) == other.offset_at(start)
}

struct ByteDiffSpan {
mut:
	start u64
	end   u64
}

struct ByteDiffScan {
	limit int
mut:
	end     u64
	count   u64
	changed u64
	ranges  []ByteDiffSpan
}

fn (mut state ByteDiffScan) record(start u64, end u64) {
	state.changed += end - start
	if state.count > 0 && state.end == start {
		if state.count <= u64(state.limit) { state.ranges[state.ranges.len - 1].end = end }
	} else {
		state.count++
		if state.count <= u64(state.limit) {
			state.ranges << ByteDiffSpan{ start: start, end: end }
		}
	}
	state.end = end
}

fn (mut state ByteDiffScan) compare(before &image.Image, after &image.Image, left DiffSpan, right DiffSpan, start u64, end u64) {
	if !left.backed && !right.backed { return }
	left_offset := int(left.offset_at(start))
	right_offset := int(right.offset_at(start))
	length := int(end - start)
	mut run := -1
	for offset in 0 .. length {
		a := if left.backed { before.data[left_offset + offset] } else { u8(0) }
		b := if right.backed { after.data[right_offset + offset] } else { u8(0) }
		if a != b {
			if run < 0 { run = offset }
		} else if run >= 0 {
			state.record(start + u64(run), start + u64(offset))
			run = -1
		}
	}
	if run >= 0 { state.record(start + u64(run), end) }
}

fn diff_boundary_list(left &[]DiffSpan, right &[]DiffSpan) []u64 {
	mut points := []u64{cap: (left.len + right.len) * 2}
	for spans in [left, right] {
		for span in *spans {
			points << span.start
			points << span.end
		}
	}
	points.sort()
	return points
}

fn diff_window(opts DiffOptions) !(u64, u64) {
	if !opts.window { return u64(0), ~u64(0) }
	if opts.length == 0 || opts.length > ~u64(0) - opts.address {
		return error('invalid diff range: length must be positive and the end must fit in 64 bits')
	}
	return opts.address, opts.address + opts.length
}

// Compare loaded bytes and metadata. Discovery runs when an analysis option is selected.
pub fn diff_programs(before &image.Image, after &image.Image, opts DiffOptions) !ProgramDiff {
	if opts.max_ranges < 0 { return error('byte range limit must be nonnegative') }
	start, end := diff_window(opts)!
	left_origin := diff_origin(before, opts.relative)
	right_origin := diff_origin(after, opts.relative)
	left := diff_spans(before, left_origin, start, end)!
	right := diff_spans(after, right_origin, start, end)!
	points := diff_boundary_list(&left, &right)
	mut mappings := []DiffMappingChange{}
	mut bytes := ByteDiffScan{ limit: opts.max_ranges }
	mut left_index := 0
	mut right_index := 0
	mut added := u64(0)
	mut removed := u64(0)
	mut compared := u64(0)
	for i in 1 .. points.len {
		first, last := points[i - 1], points[i]
		if first == last { continue }
		a, next_left := diff_span_at(&left, first, left_index)
		b, next_right := diff_span_at(&right, first, right_index)
		left_index = next_left
		right_index = next_right
		if a.end == 0 && b.end == 0 { continue }
		length := last - first
		if a.end == 0 {
			added += length
		} else if b.end == 0 {
			removed += length
		} else {
			compared += length
			bytes.compare(before, after, a, b, first, last)
			if a.same_mapping_at(b, first) { continue }
		}
		mappings << DiffMappingChange{
			start:  diff_address(first)
			length: length
			status: if a.end == 0 {
				'added'
			} else if b.end == 0 {
				'removed'
			} else {
				'changed'
			}
			before: a.side_at(left_origin, first)
			after:  b.side_at(right_origin, first)
		}
	}
	mut ranges := []DiffByteRange{cap: bytes.ranges.len}
	for range in bytes.ranges {
		length := range.end - range.start
		sample := if length < 16 { length } else { u64(16) }
		a := left_origin + range.start
		b := right_origin + range.start
		left_sample := before.bytes_at(a, sample)!
		right_sample := after.bytes_at(b, sample)!
		ranges << DiffByteRange{ start: diff_address(range.start), length: length, before_address: diff_address(a), after_address: diff_address(b), before_hex: left_sample.hex(), after_hex: right_sample.hex() }
	}
	analysis := if opts.references || opts.stack_references || opts.register_references || opts.instructions {
		diff_analysis(before, after, opts, start, end)!
	} else {
		AnalysisDiff{}
	}
	return ProgramDiff{
		before:              diff_image(before, left_origin)
		after:               diff_image(after, right_origin)
		coordinates:         if opts.relative { 'mapping_offset' } else { 'virtual_address' }
		start:               if opts.window { diff_address(start) } else { '' }
		end:                 if opts.window { diff_address(end) } else { '' }
		compared_bytes:      compared
		changed_bytes:       bytes.changed
		added_bytes:         added
		removed_bytes:       removed
		omitted_byte_ranges: bytes.count - u64(ranges.len)
		byte_ranges:         ranges
		mappings:            mappings
		references:          analysis.references
		instructions:        analysis.instructions
		metadata:            if opts.window {
			[]DiffMetadataChange{}
		} else {
			diff_metadata(before, after, left_origin, right_origin)
		}
	}
}
