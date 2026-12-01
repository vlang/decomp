// SPDX-License-Identifier: MIT
module pipeline

pub enum ReferenceScope {
	all
	to
	from
	function
}

pub struct ReferencePage {
pub:
	references []DiffReference
	total      int
}

// Query decoded instruction sites and loader references without collapsing
// multiple instructions that refer to the same address.
pub fn (s &Session) site_references(scope ReferenceScope, address u64, cursor int, limit int) !ReferencePage {
	if scope == .all { return error('references requires scope to, from, or function') }
	if cursor < 0 || limit < 1 || limit > 5000 { return error('invalid cursor or limit (1..5000)') }
	mut scan := ReferenceScan{ scope: scope, query: address }
	if scope == .function {
		index := s.program.find_address(address) or { return error('no function contains 0x${address:x}') }
		scan.code_references(&s.img, &s.program.functions[index])
	} else {
		scan.image_references(&s.img, &s.program)
	}
	mut keys := scan.rows.keys()
	if cursor > keys.len { return error('reference cursor is past the end of the results') }
	keys.sort_with_compare(compare_reference_keys)
	end := if keys.len - cursor < limit { keys.len } else { cursor + limit }
	mut rows := []DiffReference{cap: end - cursor}
	for key in keys[cursor..end] { rows << scan.rows[key].clone() }
	return ReferencePage{ references: rows, total: keys.len }
}

fn compare_reference_keys(a &string, b &string) int {
	left := a.index_u8(`:`)
	right := b.index_u8(`:`)
	if left != right { return left - right }
	if *a == *b { return 0 }
	return if *a < *b { -1 } else { 1 }
}
