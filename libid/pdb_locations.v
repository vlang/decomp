// CodeView register and range records, including optimized lifetime gaps.
// Layouts: llvm/DebugInfo/CodeView/{CodeViewRegisters.def,SymbolRecord.h}.
module libid

fn pdb_register(machine u16, reg u64) string {
	if machine == 0xaa64 {
		if reg >= 50 && reg <= 80 { return 'x${reg - 50}' }
		if reg == 81 { return 'sp' }
		for base in [u64(100), 140, 180] {
			if reg >= base && reg < base + 32 { return 'v${reg - base}' }
		}
		return ''
	}
	if machine != 0x8664 { return '' }
	general := ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10', 'r11',
		'r12', 'r13', 'r14', 'r15']
	if reg >= 328 && reg <= 343 { return general[int(reg - 328)].clone() }
	if reg >= 17 && reg <= 24 {
		legacy := ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi']
		return legacy[int(reg - 17)].clone()
	}
	if reg >= 154 && reg <= 161 { return 'xmm${reg - 154}' }
	if reg >= 252 && reg <= 259 { return 'xmm${reg - 244}' }
	return ''
}

fn pdb_frame_register(machine u16, encoded u64) string {
	if machine != 0x8664 { return '' }
	return match encoded {
		1 { 'rsp' }
		2 { 'rbp' }
		3 { 'r13' }
		else { '' }
	}
}

struct PdbGap {
	start u64
	end   u64
}

fn pdb_location(data &[]u8, record PdbRecord, machine u16, frame &string, base u64, rvas &[]u64, function &DebugName) []DebugLocation {
	mut r := PdbReader{ data: data, pos: record.start, end: record.end }
	mut piece := DebugPiece{}
	match record.kind {
		0x1141 {
			reg := r.integer(2) or { return [DebugLocation{}] }
			r.skip(2) or { return [DebugLocation{}] }
			name := pdb_register(machine, reg)
			if name.len == 0 { return [DebugLocation{}] }
			piece = DebugPiece{ kind: .register, register: name }
		}
		0x1142, 0x1144 {
			offset := i64(i32(r.integer(4) or { return [DebugLocation{}] }))
			if frame.len == 0 { return [DebugLocation{}] }
			piece = DebugPiece{ kind: .register_offset, register: frame.clone(), offset: offset }
		}
		0x1145 {
			reg := r.integer(2) or { return [DebugLocation{}] }
			flags := r.integer(2) or { return [DebugLocation{}] }
			offset := i64(i32(r.integer(4) or { return [DebugLocation{}] }))
			name := pdb_register(machine, reg)
			if flags != 0 || name.len == 0 { return [DebugLocation{}] }
			piece = DebugPiece{ kind: .register_offset, register: name, offset: offset }
		}
		else { return [DebugLocation{}] }
	}
	if record.kind == 0x1144 {
		if function.size == 0 || function.size > ~u64(0) - function.address {
			return [DebugLocation{}]
		}
		return [DebugLocation{ start: function.address, end: function.address + function.size, supported: true, pieces: [piece] }]
	}
	offset := u32(r.integer(4) or { return [DebugLocation{}] })
	segment := u16(r.integer(2) or { return [DebugLocation{}] })
	length := r.integer(2) or { return [DebugLocation{}] }
	start := section_va(base, rvas, segment, offset) or { return [DebugLocation{}] }
	if length == 0 || length > ~u64(0) - start { return [DebugLocation{}] }
	end := start + length
	if function.address > start || (function.size > 0 && (function.size > ~u64(0) - function.address || end > function.address + function.size)) {
		return [DebugLocation{}]
	}
	mut gaps := []PdbGap{}
	for r.pos < r.end {
		at := r.integer(2) or { return [DebugLocation{}] }
		size := r.integer(2) or { return [DebugLocation{}] }
		if at > length || size > length - at { return [DebugLocation{}] }
		gaps << PdbGap{start + at, start + at + size}
	}
	gaps.sort(a.start < b.start)
	mut locations := []DebugLocation{}
	mut cursor := start
	for gap in gaps {
		if gap.start < cursor { return [DebugLocation{}] }
		if gap.start > cursor {
			locations << DebugLocation{ start: cursor, end: gap.start, supported: true, pieces: [piece.clone()] }
		}
		cursor = gap.end
	}
	if cursor < end {
		locations << DebugLocation{ start: cursor, end: end, supported: true, pieces: [piece.clone()] }
	}
	return locations
}
