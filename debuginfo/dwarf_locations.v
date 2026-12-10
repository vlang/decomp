// SPDX-License-Identifier: MIT
module debuginfo

import libid

struct PcRange {
	start u64
	end   u64
}

fn location_expression(file &[]u8, sections &map[string]Span, unit &Unit, span Span, frame_base libid.DebugPiece) ![]libid.DebugPiece {
	mut r := DwarfReader{ at: span.start, end: span.end }
	mut pieces := []libid.DebugPiece{}
	mut piece := libid.DebugPiece{}
	for r.at < r.end {
		op := r.unsigned(file, 1)!
		if op in [u64(0x93), 0x9d] { // DW_OP_piece, DW_OP_bit_piece.
			size := r.uleb(file)!
			if size > 0xffffffff { return error('DWARF location piece too large') }
			bits := if op == 0x93 { size * 8 } else { size }
			offset := if op == 0x9d { r.uleb(file)! } else { u64(0) }
			pieces << libid.DebugPiece{ ...piece, bits: bits, bit_offset: offset }
			piece = libid.DebugPiece{}
			continue
		}
		if piece.kind != .unavailable { return error('compound DWARF location expression') }
		piece = location_operand(file, sections, unit, op, frame_base, mut r)!
	}
	if pieces.len == 0 && piece.kind != .unavailable {
		pieces << piece
	} else if piece.kind != .unavailable {
		return error('DWARF location piece has no size')
	}
	return pieces
}

fn location_operand(file &[]u8, sections &map[string]Span, unit &Unit, op u64, frame_base libid.DebugPiece, mut r DwarfReader) !libid.DebugPiece {
	if op >= 0x50 && op <= 0x6f {
		return libid.DebugPiece{ kind: .register, register: int(op - 0x50) }
	}
	if op >= 0x70 && op <= 0x8f {
		return libid.DebugPiece{ kind: .register_relative, register: int(op - 0x70), offset: r.sleb(file)! }
	}
	match op {
		0x03, 0xa1 {
			address := if op == 0x03 {
				r.unsigned(file, unit.address_size)!
			} else {
				index := r.uleb(file)!
				indexed_at(file, sections['.debug_addr'], unit.address_base, index, unit.address_size) or {
					return error('invalid DWARF address index')
				}
			}
			return libid.DebugPiece{ kind: .address, address: address }
		}
		0x90, 0x92 {
			reg := r.uleb(file)!
			if reg > 0xffff { return error('DWARF register number too large') }
			return if op == 0x90 {
				libid.DebugPiece{ kind: .register, register: int(reg) }
			} else {
				libid.DebugPiece{ kind: .register_relative, register: int(reg), offset: r.sleb(file)! }
			}
		}
		0x91 {
			offset := r.sleb(file)!
			if frame_base.kind == .cfa_relative {
				return libid.DebugPiece{ kind: .cfa_relative, offset: offset }
			}
			if frame_base.kind in [.register, .register_relative] {
				base := frame_base.offset
				if (base > 0 && offset > i64(0x7fffffffffffffff) - base)
					|| (base < 0 && offset < i64(-0x7fffffffffffffff - 1) - base) {
					return error('DWARF frame offset overflow')
				}
				return libid.DebugPiece{ kind: .register_relative, register: frame_base.register, offset: base + offset }
			}
			return libid.DebugPiece{ kind: .frame_relative, offset: offset }
		}
		0x9c { return libid.DebugPiece{ kind: .cfa_relative } } // DW_OP_call_frame_cfa.
		else { return error('unsupported DWARF location operation') }
	}
}

fn function_frame_base(file &[]u8, sections &map[string]Span, unit &Unit, index int) libid.DebugPiece {
	attr := unit.attr(index, 0x40) or { return libid.DebugPiece{} }
	if attr.kind != .block { return libid.DebugPiece{} }
	pieces := location_expression(file, sections, unit, attr.span, libid.DebugPiece{}) or { return libid.DebugPiece{} }
	return if pieces.len == 1 && pieces[0].bits == 0 { pieces[0] } else { libid.DebugPiece{} }
}

fn dwarf_locations(file &[]u8, sections &map[string]Span, unit &Unit, index int, scope PcRange, frame_base libid.DebugPiece) []libid.DebugLocation {
	attr := unit.attr(index, 0x02) or { return []libid.DebugLocation{} }
	if attr.kind == .block {
		pieces := location_expression(file, sections, unit, attr.span, frame_base) or { return []libid.DebugLocation{} }
		if pieces.len > 0 {
			return [libid.DebugLocation{ start: scope.start, end: scope.end, pieces: pieces }]
		}
		return []libid.DebugLocation{}
	}
	return read_location_list(file, sections, unit, attr, frame_base) or { []libid.DebugLocation{} }
}

fn read_location_list(file &[]u8, sections &map[string]Span, unit &Unit, attr Attr, frame_base libid.DebugPiece) ![]libid.DebugLocation {
	v5 := unit.version >= 5
	section := sections[if v5 { '.debug_loclists' } else { '.debug_loc' }]
	mut offset := attr.value
	if attr.kind == .location_index && v5 {
		relative := indexed_at(file, section, unit.location_base, offset, unit.offset_size) or { return error('invalid location list index') }
		offset = checked_add(unit.location_base, relative) or { return error('location list offset overflow') }
	} else if attr.kind != .section_offset && !(unit.version <= 3 && attr.kind == .number) {
		return error('invalid DWARF location list form')
	}
	if offset >= u64(section.end - section.start) {
		return error('location list offset outside its section')
	}
	mut r := DwarfReader{ at: section.start + int(offset), end: section.end }
	mut base := unit.low_pc
	mut out := []libid.DebugLocation{}
	for r.at < r.end {
		if out.len >= 4096 { return error('DWARF location list entry limit') }
		mut range := PcRange{}
		mut default_location := false
		if v5 {
			op := r.unsigned(file, 1)!
			if op == 0 { return out }
			if op in [u64(1), 6] {
				base = if op == 1 {
					location_address(file, sections, unit, mut r)!
				} else {
					r.unsigned(file, unit.address_size)!
				}
				continue
			}
			default_location = op == 5
			range = v5_location_range(file, sections, unit, op, base, mut r)!
		} else {
			start := r.unsigned(file, unit.address_size)!
			end := r.unsigned(file, unit.address_size)!
			if start == 0 && end == 0 { return out }
			marker := if unit.address_size == 8 { ~u64(0) } else { u64(0xffffffff) }
			if start == marker {
				base = end
				continue
			}
			range = location_offset_range(base, start, end)!
		}
		size := if v5 { r.uleb(file)! } else { r.unsigned(file, 2)! }
		span := r.skip(size)!
		if !default_location && range.end <= range.start { continue }
		pieces := location_expression(file, sections, unit, span, frame_base) or { []libid.DebugPiece{} }
		// An uninterpreted range still shadows a default location.
		out << libid.DebugLocation{ start: range.start, end: range.end, pieces: pieces }
	}
	return error('unterminated location list')
}

fn location_address(file &[]u8, sections &map[string]Span, unit &Unit, mut r DwarfReader) !u64 {
	index := r.uleb(file)!
	return indexed_at(file, sections['.debug_addr'], unit.address_base, index, unit.address_size) or {
		return error('invalid DWARF address index')
	}
}

fn location_offset_range(base u64, start u64, end u64) !PcRange {
	first := checked_add(base, start) or { return error('location start address overflow') }
	last := checked_add(base, end) or { return error('location end address overflow') }
	return PcRange{first, last}
}

fn v5_location_range(file &[]u8, sections &map[string]Span, unit &Unit, op u64, base u64, mut r DwarfReader) !PcRange {
	match op {
		2 {
			return PcRange{location_address(file, sections, unit, mut r)!, location_address(file, sections, unit, mut r)!}
		}
		3, 8 {
			start := if op == 3 {
				location_address(file, sections, unit, mut r)!
			} else {
				r.unsigned(file, unit.address_size)!
			}
			return location_offset_range(start, 0, r.uleb(file)!)
		}
		4 { return location_offset_range(base, r.uleb(file)!, r.uleb(file)!) }
		5 { return PcRange{} } // Default location.
		7 {
			return PcRange{r.unsigned(file, unit.address_size)!, r.unsigned(file, unit.address_size)!}
		}
		else { return error('unsupported DWARF location list entry') }
	}
}
