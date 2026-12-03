// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module debuginfo

fn checked_add(a u64, b u64) ?u64 {
	if b > ~u64(0) - a { return none }
	return a + b
}

struct AddressRange {
	start u64
	end   u64
}

fn address_ranges(file &[]u8, sections &map[string]Span, unit &Unit, ranges Attr) ?[]AddressRange {
	mut out := []AddressRange{}
	if unit.version < 5 {
		span := sections['.debug_ranges']
		if span.start > span.end || ranges.value >= u64(span.end - span.start) { return none }
		mut r := DwarfReader{ at: span.start + int(ranges.value), end: span.end }
		mut base := unit.low_pc
		marker := if unit.address_size == 8 { ~u64(0) } else { u64(0xffffffff) }
		for r.at < r.end {
			begin := r.unsigned(file, unit.address_size) or { return none }
			end := r.unsigned(file, unit.address_size) or { return none }
			if begin == 0 && end == 0 { return out }
			if begin == marker {
				base = end
				continue
			}
			if end <= begin { continue }
			out << AddressRange{checked_add(base, begin)?, checked_add(base, end)?}
			if out.len > 65536 { return none }
		}
		return none
	}
	span := sections['.debug_rnglists']
	mut offset := ranges.value
	if ranges.kind == .range_index {
		relative := indexed_at(file, span, unit.range_base, ranges.value, unit.offset_size)?
		offset = checked_add(unit.range_base, relative)?
	}
	if span.start > span.end || offset >= u64(span.end - span.start) { return none }
	mut r := DwarfReader{ at: span.start + int(offset), end: span.end }
	mut base := unit.low_pc
	for r.at < r.end {
		kind := r.unsigned(file, 1) or { return none }
		mut begin := u64(0)
		mut end := u64(0)
		match kind {
			0 { return out }
			1 {
				index := r.uleb(file) or { return none }
				base = indexed_at(file, sections['.debug_addr'], unit.address_base, index, unit.address_size)?
				continue
			}
			2 {
				a := r.uleb(file) or { return none }
				b := r.uleb(file) or { return none }
				begin = indexed_at(file, sections['.debug_addr'], unit.address_base, a, unit.address_size)?
				end = indexed_at(file, sections['.debug_addr'], unit.address_base, b, unit.address_size)?
			}
			3 {
				index := r.uleb(file) or { return none }
				length := r.uleb(file) or { return none }
				begin = indexed_at(file, sections['.debug_addr'], unit.address_base, index, unit.address_size)?
				end = checked_add(begin, length)?
			}
			4 {
				a := r.uleb(file) or { return none }
				b := r.uleb(file) or { return none }
				begin = checked_add(base, a)?
				end = checked_add(base, b)?
			}
			5 {
				base = r.unsigned(file, unit.address_size) or { return none }
				continue
			}
			6 {
				begin = r.unsigned(file, unit.address_size) or { return none }
				end = r.unsigned(file, unit.address_size) or { return none }
			}
			7 {
				begin = r.unsigned(file, unit.address_size) or { return none }
				length := r.uleb(file) or { return none }
				end = checked_add(begin, length)?
			}
			else { return none }
		}
		if end > begin { out << AddressRange{begin, end} }
		if out.len > 65536 { return none }
	}
	return none
}

fn first_range(file &[]u8, sections &map[string]Span, unit &Unit, ranges Attr) ?u64 {
	items := address_ranges(file, sections, unit, ranges)?
	if items.len == 0 { return none }
	return items[0].start
}

fn scope_ranges(file &[]u8, sections &map[string]Span, unit &Unit, index int) []AddressRange {
	mut at := index
	for at >= 0 && at < unit.dies.len {
		context := unit.context_for(at)
		if ranges := unit.attr(at, 0x55) {
			return address_ranges(file, sections, &context, ranges) or { []AddressRange{} }
		}
		if low := unit.attr(at, 0x11) {
			if high := unit.attr(at, 0x12) {
				start := attr_address(file, sections, &context, low) or { return []AddressRange{} }
				end := if high.kind in [.address, .address_index] {
					attr_address(file, sections, &context, high) or { return []AddressRange{} }
				} else {
					checked_add(start, high.value) or { return []AddressRange{} }
				}
				if end <= start { return []AddressRange{} }
				return [AddressRange{start, end}]
			}
		}
		at = unit.dies[at].parent
	}
	return [AddressRange{}]
}

fn entry_address(file &[]u8, sections &map[string]Span, unit &Unit, index int) ?u64 {
	if low := unit.attr(index, 0x11) { return attr_address(file, sections, unit, low) }
	ranges := unit.attr(index, 0x55)?
	context := unit.context_for(index)
	return first_range(file, sections, &context, ranges)
}

fn fixed_address(file &[]u8, sections &map[string]Span, unit &Unit, index int) ?u64 {
	a := unit.attr(index, 0x02)?
	if a.kind != .block || a.span.start >= a.span.end { return none }
	mut r := DwarfReader{ at: a.span.start, end: a.span.end }
	op := r.unsigned(file, 1) or { return none }
	if op == 3 && r.end - r.at == unit.address_size {
		return r.unsigned(file, unit.address_size) or { return none }
	}
	if op == 0xa1 || op == 0xfb {
		address_index := r.uleb(file) or { return none }
		if r.at != r.end { return none }
		context := unit.context_for(index)
		return indexed_at(file, sections['.debug_addr'], context.address_base, address_index, context.address_size)
	}
	return none
}
