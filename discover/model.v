// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module discover

import encoding.utf8
import x86

pub enum End {
	fallthrough
	jump
	branch
	ret
	tail_call
	indirect_jump
	trap
	noreturn
	invalid
}

pub struct Edge implements IClone {
pub:
	target u64
	kind   string
}

pub struct Block implements IClone {
pub mut:
	address      u64
	end_address  u64
	instructions []int
	edges        []Edge
	end          End
	// A nonnegative index identifies the proof in Function.tables. End stays
	// indirect_jump so older consumers retain a conservative dynamic fallback.
	table        int = -1
	stack_depth  i32 = unknown_depth
	trap_returns bool
	unknown_flow bool
	dangling     bool
	// Explicit target lists retain a dynamic continuation unless exhaustive.
	override_targets bool
	targets_complete bool
	assertion        string
}

pub struct Call implements IClone {
pub mut:
	caller               u64
	address              u64
	target               u64
	slot                 u64
	name                 string
	indirect             bool
	tail                 bool
	noreturn             bool
	import_index         int = -1
	argument_origin      u64
	heuristic            bool
	targets              []u64
	targets_complete     bool
	asserted             bool
	return_asserted      bool
	return_site_asserted bool
	assertion            string
}

pub struct Reference implements IClone {
pub:
	function u64
	address  u64
	target   u64
	kind     string
	width    int
}

// A graph owns its instruction and block arenas; subsequent stages borrow it.
pub struct Function implements IClone {
pub mut:
	address               u64
	size                  u64
	name                  string
	source                string
	demangled             string
	short_name            string
	c_name                string
	instructions          []x86.Instruction
	blocks                []Block
	calls                 []Call
	references            []Reference
	diagnostics           []string
	import_thunk          bool
	noreturn              bool
	tables                []JumpTable
	exits                 []Exit
	blocked               []u64
	tail_targets          []u64
	evidence              Evidence
	confidence            Confidence
	stage                 int = 1
	invalid               bool
	unknown_flow          bool
	suspicious            bool
	dangling              bool
	overlap               bool
	underflow             bool
	tables_off            bool
	unresolved_table_like int
	unresolved_other      int
	thunk                 Thunk
	funclet_parent        u64
	funclet_kind          string
}

pub struct Program {
pub mut:
	functions       []Function
	diagnostics     []string
	stats           Stats
	call_edges      []CallEdge
	import_sites    []ImportSite
	analysis_ranges []RangeOverride
}

pub struct Options {
pub:
	extra_entries      []u64
	use_hints          bool = true
	pointer_scan       bool = true
	gap_scan           bool = true
	max_instructions   int  = 100000
	noreturn_addresses map[u64]bool
	debug_entries      []u64
	unproven_tables    bool = true
	// Explicit executable data ranges supplied by the loader or the caller.
	data_ranges []CodeRange
	// Code classification permits decoding; a function assertion seeds isolated code.
	overrides AnalysisOverrides
}

pub fn (p &Program) find_address(address u64) ?int {
	for i in 0 .. p.functions.len {
		f := &p.functions[i]
		if f.address == address { return i }
		for b in f.blocks { if address >= b.address && address < b.end_address { return i } }
	}
	return none
}

pub fn (p &Program) find_name(name &string) !int {
	mut found := -1
	for i in 0 .. p.functions.len {
		f := &p.functions[i]
		if f.matches_name(name) {
			if found >= 0 { return error('ambiguous function ${*name}; select --address') }
			found = i
		}
	}
	if found < 0 { return error('no function named ${*name}') }
	return found
}

pub fn (f &Function) matches_name(name &string) bool {
	return f.name == *name || f.c_name == *name || f.demangled == *name || f.short_name == *name
		|| identifier(&f.name) == *name || 'sub_${f.address:x}' == *name
}

// folded_name is already lowercased by the caller for the symbol scan.
pub fn (f &Function) matches_folded_name(folded_name &string) bool {
	return [f.name, f.c_name, f.demangled, f.short_name].any(it != ''
		&& utf8.to_lower(it) == *folded_name)
		|| utf8.to_lower(identifier(&f.name)) == *folded_name || 'sub_${f.address:x}' == *folded_name
}

pub fn identifier(name &string) string {
	mut out := []u8{cap: name.len + 1}
	for c in name.bytes() {
		if (c >= `a` && c <= `z`) || (c >= `A` && c <= `Z`) || c == `_` || (c >= `0` && c <= `9` && out.len > 0) {
			out << c
		} else {
			out << `_`
		}
	}
	if out.len == 0 { return 'unnamed' }
	return out.bytestr()
}

pub fn default_noreturn(name &string) bool {
	mut n := name.all_before('@')
	if n.starts_with('__imp_') { n = n[6..].clone() }
	return n in ['abort', 'exit', '_exit', '_Exit', 'quick_exit', '__stack_chk_fail',
		'__stack_chk_fail_local', '__assert_fail', '__assert', '__assert_rtn', '_assert', '_wassert',
		'__cxa_throw', '__cxa_rethrow', '__cxa_bad_cast', '__cxa_bad_typeid', '__cxa_pure_virtual',
		'_Unwind_Resume', 'longjmp', '_longjmp', 'siglongjmp', '__longjmp_chk', '__fortify_fail',
		'__chk_fail', 'pthread_exit', 'ExitProcess', 'ExitThread', 'FatalExit', 'RaiseFailFastException',
		'_CxxThrowException', '_invalid_parameter_noinfo_noreturn', 'terminate'] || (n.starts_with('_ZSt') && n.contains('__throw_'))
}
