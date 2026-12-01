// SPDX-License-Identifier: MIT
// fd-discover data.rs/program.rs: owned proof records and copyable evidence.
module discover

pub const unknown_depth = i32(-2147483648)

pub enum Evidence {
	weak
	hinted
	strong
}

pub enum Confidence {
	low
	medium
	high
}

pub struct CodeRange {
pub mut:
	start u64
	end   u64
}

pub struct EntryEncoding {
pub:
	size   int
	signed bool
	shift  int
	base   u64
}

pub struct JumpTable implements IClone {
pub mut:
	jump     u64
	load     u64
	address  u64
	encoding EntryEncoding
	targets  []u64
	// Exhaustive edge set. For asserted tables this is an analyst assumption,
	// not a machine proof; consumers must retain asserted/assertion provenance.
	bound_proven bool
	extents      []CodeRange
	asserted     bool
	assertion    string
	// Registers whose facts can strengthen an otherwise heuristic proof.
	needs u32
}

pub struct Exit {
pub:
	address u64
	target  u64
	depth   i32
}

pub enum ThunkKind {
	none
	jump
	this_adjust
	virtual_call
	jump_rax
}

pub struct Thunk {
pub:
	kind   ThunkKind
	target u64
	delta  i32
	offset u32
}

pub struct CallEdge {
pub:
	caller int
	callee int
	tail   bool
}

pub struct ImportSite {
pub:
	address      u64
	import_index int
}

pub struct Stats {
pub mut:
	functions             int
	explorations          u64
	instructions_decoded  u64
	instructions          u64
	blocks                u64
	call_sites            u64
	import_sites          u64
	noreturn_functions    int
	import_thunks         int
	jump_tables           int
	jump_tables_unproven  int
	jump_tables_asserted  int
	unresolved_table_like int
	unresolved_other      int
	merged_fragments      int
	interior_calls        int
	rejected_candidates   int
	calls_cut             int
	tail_exits            int
	indirect_tail_calls   int
	exits_depth_unknown   int
	exits_on_frame        int
	code_bytes            u64
	bytes_in_functions    u64
	bytes_padding         u64
	bytes_data            u64
	bytes_unreached       u64
	bytes_unreachable     u64
	bytes_linker_stubs    u64
	bytes_unexplained     u64
}

pub fn (f &Function) block_at(address u64) ?int {
	mut lo := 0
	mut hi := f.blocks.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if f.blocks[mid].address < address { lo = mid + 1 } else { hi = mid }
	}
	if lo < f.blocks.len && f.blocks[lo].address == address { return lo }
	return none
}

pub fn (f &Function) is_clean() bool {
	return f.blocks.len > 0 && !f.invalid && !f.unknown_flow && !f.suspicious && !f.tables_off
}

pub fn (p &Program) function_at(address u64) ?int {
	mut lo := 0
	mut hi := p.functions.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if p.functions[mid].address < address { lo = mid + 1 } else { hi = mid }
	}
	if lo < p.functions.len && p.functions[lo].address == address { return lo }
	return none
}

pub fn (p &Program) callees(function int) []CallEdge {
	mut out := []CallEdge{}
	for edge in p.call_edges { if edge.caller == function { out << edge } }
	return out
}

pub fn (p &Program) callers(function int) []CallEdge {
	mut out := []CallEdge{}
	for edge in p.call_edges { if edge.callee == function { out << edge } }
	return out
}

pub fn (p &Program) import_at(address u64) ?int {
	mut lo := 0
	mut hi := p.import_sites.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if p.import_sites[mid].address < address { lo = mid + 1 } else { hi = mid }
	}
	if lo < p.import_sites.len && p.import_sites[lo].address == address {
		return p.import_sites[lo].import_index
	}
	return none
}

fn normalize_ranges(mut ranges []CodeRange) {
	ranges.sort(a.start < b.start)
	mut out := []CodeRange{}
	for range in ranges {
		if range.end <= range.start { continue }
		if out.len > 0 && range.start <= out[out.len - 1].end {
			if range.end > out[out.len - 1].end { out[out.len - 1].end = range.end }
		} else {
			out << range
		}
	}
	ranges = out.clone()
}

fn range_at(ranges &[]CodeRange, address u64) ?CodeRange {
	mut lo := 0
	mut hi := ranges.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if ranges[mid].end <= address { lo = mid + 1 } else { hi = mid }
	}
	if lo < ranges.len && ranges[lo].start <= address { return ranges[lo] }
	return none
}

fn range_boundary(ranges &[]CodeRange, from u64, to u64) ?u64 {
	mut lo := 0
	mut hi := ranges.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if ranges[mid].end <= from { lo = mid + 1 } else { hi = mid }
	}
	if lo < ranges.len {
		at := if ranges[lo].start > from { ranges[lo].start } else { from }
		if at < to { return at }
	}
	return none
}
