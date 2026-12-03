// Decode storage descriptions without evaluating arbitrary DWARF programs.
module debuginfo

import image
import libid

fn dwarf_register(arch image.Arch, number u64) string {
	if arch == .aarch64 {
		if number <= 30 { return 'x${number}' }
		if number == 31 { return 'sp' }
		if number >= 64 && number <= 95 { return 'v${number - 64}' }
		return ''
	}
	general := ['rax', 'rdx', 'rcx', 'rbx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10', 'r11',
		'r12', 'r13', 'r14', 'r15', 'rip']
	if number < u64(general.len) { return general[int(number)].clone() }
	if number >= 17 && number <= 32 { return 'xmm${number - 17}' }
	return ''
}

fn location_expression(file &[]u8, sections &map[string]Span, context &Unit, span Span, start u64, end u64) libid.DebugLocation {
	if span.start < 0 || span.end > file.len || span.start >= span.end {
		return libid.DebugLocation{ start: start, end: end }
	}
	raw := file[span.start..span.end].clone()
	pieces := parse_location_expression(file, sections, context, span) or {
		return libid.DebugLocation{ start: start, end: end, expression: raw }
	}
	return libid.DebugLocation{ start: start, end: end, pieces: pieces, supported: true, expression: raw }
}

fn parse_location_expression(file &[]u8, sections &map[string]Span, context &Unit, span Span) ![]libid.DebugPiece {
	mut pieces := []libid.DebugPiece{}
	parse_location_expression_into(file, sections, context, span, mut pieces)!
	return pieces
}

fn parse_location_expression_into(file &[]u8, sections &map[string]Span, context &Unit, span Span, mut pieces []libid.DebugPiece) ! {
	mut r := DwarfReader{ at: span.start, end: span.end }
	mut current := libid.DebugPiece{}
	mut operations := 0
	for r.at < r.end {
		operations++
		if operations > 256 { return error('DWARF location operation limit') }
		op := r.unsigned(file, 1)!
		if op in [u64(0x93), 0x9d] {
			size := r.uleb(file)!
			// Check byte counts before multiplication: a malformed ULEB can
			// otherwise wrap into a plausible small scalar piece. Explicit empty
			// pieces also must not become our bits=0 "whole location" sentinel.
			if size == 0 || size > (if op == 0x93 { u64(8192) } else { u64(65536) }) {
				return error('empty or oversized location piece')
			}
			bits := if op == 0x93 { size * 8 } else { size }
			offset := if op == 0x9d { r.uleb(file)! } else { u64(0) }
			if bits > 65536 || offset > 65536 || current.kind == .unknown {
				return error('unavailable or oversized location piece')
			}
			pieces << libid.DebugPiece{ ...current, bits: int(bits), bit_offset: int(offset) }
			current = libid.DebugPiece{}
			continue
		}
		if op == 0x23 {
			add := r.uleb(file)!
			if add > u64(0x7fffffffffffffff) { return error('location offset overflows') }
			if current.kind in [.frame_offset, .cfa_offset, .register_offset] {
				if current.offset > i64(0x7fffffffffffffff) - i64(add) {
					return error('location offset overflows')
				}
				current = libid.DebugPiece{ ...current, offset: current.offset + i64(add) }
			} else if current.kind in [.address, .constant] {
				value := checked_add(current.value, add) or { return error('location address overflows') }
				current = libid.DebugPiece{ ...current, value: value }
			} else {
				return error('unsupported location arithmetic')
			}
			continue
		}
		if op == 0x9f {
			if current.kind == .address {
				current = libid.DebugPiece{ ...current, kind: .constant }
			}
			if current.kind != .constant { return error('computed stack values require execution') }
			continue
		}
		if current.kind != .unknown { return error('unsupported location stack program') }
		if (op >= 0x50 && op <= 0x6f) || op == 0x90 {
			number := if op == 0x90 { r.uleb(file)! } else { op - 0x50 }
			reg := dwarf_register(context.arch, number)
			if reg.len == 0 { return error('unsupported DWARF register') }
			current = libid.DebugPiece{ kind: .register, register: reg }
		} else if (op >= 0x70 && op <= 0x8f) || op == 0x92 {
			number := if op == 0x92 { r.uleb(file)! } else { op - 0x70 }
			reg := dwarf_register(context.arch, number)
			offset := r.sleb(file)!
			if reg.len == 0 { return error('unsupported DWARF base register') }
			current = libid.DebugPiece{ kind: .register_offset, register: reg, offset: offset }
		} else if op == 0x91 {
			current = libid.DebugPiece{ kind: .frame_offset, offset: r.sleb(file)! }
		} else if op == 0x9c {
			current = libid.DebugPiece{ kind: .cfa_offset }
		} else if op == 3 {
			current = libid.DebugPiece{ kind: .address, value: r.unsigned(file, context.address_size)! }
		} else if op in [u64(0xa1), 0xfb] {
			index := r.uleb(file)!
			value := indexed_at(file, sections['.debug_addr'], context.address_base, index, context.address_size) or { return error('missing indexed location address') }
			current = libid.DebugPiece{ kind: .address, value: value }
		} else if op >= 0x30 && op <= 0x4f {
			current = libid.DebugPiece{ kind: .address, value: op - 0x30 }
		} else if op == 0x10 || op == 0x11 {
			value := if op == 0x10 { r.uleb(file)! } else { u64(r.sleb(file)!) }
			current = libid.DebugPiece{ kind: .address, value: value }
		} else if op == 0x9e {
			size := r.uleb(file)!
			if size == 0 || size > 8 { return error('unsupported implicit value width') }
			current = libid.DebugPiece{ kind: .constant, value: r.unsigned(file, int(size))!, bits: int(size * 8) }
		} else {
			return error('unsupported DWARF location opcode ${op}')
		}
	}
	if current.kind != .unknown { pieces << current }
	if pieces.len == 0 { return error('empty location') }
}

fn location_list(file &[]u8, sections &map[string]Span, context &Unit, attribute Attr) ![]libid.DebugLocation {
	section := if context.version >= 5 { '.debug_loclists' } else { '.debug_loc' }
	span := sections[section] or { return error('missing location list section') }
	mut offset := attribute.value
	if attribute.kind == .location_index {
		relative := indexed_at(file, span, context.location_base, offset, context.offset_size) or { return error('invalid location list index') }
		offset = checked_add(context.location_base, relative) or { return error('location list offset overflows') }
	}
	if offset >= u64(span.end - span.start) { return error('invalid location list offset') }
	mut r := DwarfReader{ at: span.start + int(offset), end: span.end }
	mut base := context.low_pc
	mut locations := []libid.DebugLocation{}
	marker := if context.address_size == 8 { ~u64(0) } else { u64(0xffffffff) }
	for r.at < r.end {
		if locations.len >= 65536 { return error('location list entry limit') }
		mut start := u64(0)
		mut end := u64(0)
		mut default_location := false
		if context.version < 5 {
			first := r.unsigned(file, context.address_size)!
			last := r.unsigned(file, context.address_size)!
			if first == 0 && last == 0 { return locations }
			if first == marker {
				base = last
				continue
			}
			start = checked_add(base, first) or { return error('location start overflows') }
			end = checked_add(base, last) or { return error('location end overflows') }
		} else {
			kind := r.unsigned(file, 1)!
			match kind {
				0 { return locations }
				1 {
					index := r.uleb(file)!
					base = indexed_at(file, sections['.debug_addr'], context.address_base, index, context.address_size) or { return error('missing location base address') }
					continue
				}
				2, 3 {
					index := r.uleb(file)!
					last := r.uleb(file)!
					start = indexed_at(file, sections['.debug_addr'], context.address_base, index, context.address_size) or { return error('missing location start address') }
					end = if kind == 2 {
						indexed_at(file, sections['.debug_addr'], context.address_base, last, context.address_size) or { return error('missing location end address') }
					} else {
						checked_add(start, last) or { return error('location end overflows') }
					}
				}
				4 {
					first := r.uleb(file)!
					last := r.uleb(file)!
					start = checked_add(base, first) or { return error('location start overflows') }
					end = checked_add(base, last) or { return error('location end overflows') }
				}
				5 { default_location = true }
				6 {
					base = r.unsigned(file, context.address_size)!
					continue
				}
				7 {
					start = r.unsigned(file, context.address_size)!
					end = r.unsigned(file, context.address_size)!
				}
				8 {
					start = r.unsigned(file, context.address_size)!
					size := r.uleb(file)!
					end = checked_add(start, size) or { return error('location end overflows') }
				}
				else { return error('unsupported location list entry ${kind}') }
			}
		}
		size := if context.version >= 5 { r.uleb(file)! } else { r.unsigned(file, 2)! }
		expression := r.skip(size)!
		if !default_location && end <= start { return error('invalid location interval') }
		locations << location_expression(file, sections, context, expression, start, end)
	}
	return error('unterminated location list')
}

fn debug_locations(file &[]u8, sections &map[string]Span, unit &Unit, index int, name u64) []libid.DebugLocation {
	attribute := unit.attr(index, name) or { return []libid.DebugLocation{} }
	context := unit.context_for(index)
	scopes := scope_ranges(file, sections, unit, index)
	mut raw := []libid.DebugLocation{}
	if attribute.kind == .block {
		raw << location_expression(file, sections, &context, attribute.span, 0, 0)
	} else if attribute.kind in [.number, .location_index] {
		raw = location_list(file, sections, &context, attribute) or { return [libid.DebugLocation{}] }
	} else {
		return [libid.DebugLocation{}]
	}
	return scoped_locations(&raw, &scopes, attribute.kind != .block)
}

fn scoped_locations(raw &[]libid.DebugLocation, scopes &[]AddressRange, list bool) []libid.DebugLocation {
	mut out := []libid.DebugLocation{}
	mut excluded := []AddressRange{}
	mut defaults := 0
	if list {
		for item in raw {
			if item.start == 0 && item.end == 0 {
				defaults++
			} else {
				excluded << AddressRange{ start: item.start, end: item.end }
			}
		}
		if defaults > 1 { return [libid.DebugLocation{}] }
		excluded.sort(a.start < b.start)
	}
	for item in raw {
		for scope in scopes {
			// DW_LLE_default_location applies only outside every explicit
			// interval, including an interval with an unsupported expression.
			if list && item.start == 0 && item.end == 0 {
				if scope.end <= scope.start {
					out << libid.DebugLocation{ expression: item.expression.clone() }
					continue
				}
				mut cursor := scope.start
				for interval in excluded {
					if interval.end <= cursor { continue }
					if interval.start >= scope.end { break }
					if interval.start > cursor {
						out << libid.DebugLocation{ start: cursor, end: interval.start, pieces: item.pieces.clone(), supported: item.supported, expression: item.expression.clone() }
					}
					cursor = if interval.end < scope.end { interval.end } else { scope.end }
				}
				if cursor < scope.end {
					out << libid.DebugLocation{ start: cursor, end: scope.end, pieces: item.pieces.clone(), supported: item.supported, expression: item.expression.clone() }
				}
				continue
			}
			start := if item.start == 0 && item.end == 0 {
				scope.start
			} else if scope.start == 0 && scope.end == 0 {
				item.start
			} else if item.start > scope.start {
				item.start
			} else {
				scope.start
			}
			end := if item.start == 0 && item.end == 0 {
				scope.end
			} else if scope.start == 0 && scope.end == 0 {
				item.end
			} else if item.end < scope.end {
				item.end
			} else {
				scope.end
			}
			if end > start || (start == 0 && end == 0) {
				out << libid.DebugLocation{ start: start, end: end, pieces: item.pieces.clone(), supported: item.supported, expression: item.expression.clone() }
			}
		}
	}
	return out
}

fn debug_local(file &[]u8, sections &map[string]Span, unit &Unit, index int) ?libid.DebugVariable {
	name := name_of(file, sections, unit, index, 0)?
	typ := type_text(file, sections, unit, index)
	mut locations := debug_locations(file, sections, unit, index, 2)
	if locations.len == 0 {
		if value := unit.attr(index, 0x1c) {
			if value.kind in [.number, .signed] {
				for scope in scope_ranges(file, sections, unit, index) {
					locations << libid.DebugLocation{ start: scope.start, end: scope.end, pieces: [libid.DebugPiece{ kind: .constant, value: value.value }], supported: true }
				}
			}
		}
	}
	return libid.DebugVariable{ name: name.clone(), typ: typ.text.clone(), scalar: typ.scalar.clone(), locations: locations }
}
