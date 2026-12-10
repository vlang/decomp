// SPDX-License-Identifier: MIT
module libid

fn pdb_defrange(mut r PdbReader, kind u16, base u64, rvas &[]u64, function_start u64, function_size u64) ![]DebugLocation {
	mut piece := DebugPiece{}
	match kind {
		0x1141 {
			reg := r.integer(2)!
			r.skip(2)!
			piece = DebugPiece{ kind: .register, register: int(reg) }
		}
		0x1142, 0x1144 {
			piece = DebugPiece{ kind: .frame_relative, offset: i64(i32(r.integer(4)!)) }
		}
		0x1145 {
			reg := r.integer(2)!
			flags := r.integer(2)!
			offset := i64(i32(r.integer(4)!))
			if flags & 1 != 0 { return []DebugLocation{} } // Subfield range.
			piece = DebugPiece{ kind: .register_relative, register: int(reg), offset: offset }
		}
		else { return []DebugLocation{} }
	}
	if function_size == 0 || function_size > ~u64(0) - function_start { return []DebugLocation{} }
	function_end := function_start + function_size
	if kind == 0x1144 {
		return [DebugLocation{ start: function_start, end: function_end, pieces: [piece] }]
	}
	offset := u32(r.integer(4)!)
	segment := u16(r.integer(2)!)
	size := r.integer(2)!
	start := section_va(base, rvas, segment, offset) or { return error('invalid PDB range section') }
	if start < function_start || start > function_end || size > function_end - start {
		return []DebugLocation{}
	}
	mut out := []DebugLocation{}
	mut cursor := u64(0)
	for r.pos < r.end {
		gap := r.integer(2)!
		width := r.integer(2)!
		if gap < cursor || gap > size || width > size - gap {
			return error('invalid PDB range gap')
		}
		if cursor < gap {
			out << DebugLocation{ start: start + cursor, end: start + gap, pieces: [piece] }
		}
		cursor = gap + width
	}
	if cursor < size {
		out << DebugLocation{ start: start + cursor, end: start + size, pieces: [piece] }
	}
	return out
}
