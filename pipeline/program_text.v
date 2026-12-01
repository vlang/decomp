// SPDX-License-Identifier: MIT
module pipeline

import encoding.utf8

pub struct ProgramTextSearch {
pub:
	query            string
	category         string
	function_address ?u64
	match_case       bool
	cursor           int
	limit            int
}

pub struct ProgramTextHit {
pub:
	address          string
	function_address string
	kind             string
	text             string
}

pub struct ProgramTextPage {
pub:
	matches []ProgramTextHit
	total   int
}

struct ProgramTextScan {
	needle     string
	match_case bool
	cursor     int
	limit      int
mut:
	matches []ProgramTextHit
	total   int
	labels  map[string]bool
}

fn program_text_excerpt(text &string, folded &string, offset int) string {
	preview_bytes := 320
	if text.len <= preview_bytes { return text.replace('\n', ' ').replace('\r', ' ') }
	// Unicode lowercase maps one rune to one rune, but the UTF-8 byte widths
	// can differ. Recover the position in the original spelling for previews.
	mut at := 0
	for i := 0; i < offset; i++ {
		if (*folded)[i] & 0xc0 == 0x80 { continue }
		at++
		for at < text.len && (*text)[at] & 0xc0 == 0x80 { at++ }
	}
	mut start := if at > 32 { at - 32 } else { 0 }
	for start < at && (*text)[start] & 0xc0 == 0x80 { start++ }
	mut end := if text.len - start > preview_bytes { start + preview_bytes } else { text.len }
	for end < text.len && (*text)[end] & 0xc0 == 0x80 { end-- }
	value := (*text)[start..end].replace('\n', ' ').replace('\r', ' ')
	return (if start > 0 { '…' } else { '' }) + value + (if end < text.len { '…' } else { '' })
}

fn (mut scan ProgramTextScan) add(s &Session, address u64, function ?u64, kind string, text &string) {
	if text.len == 0 { return }
	mut folded := ''
	if !scan.match_case {
		folded = if kind == 'instruction' { text.to_lower() } else { utf8.to_lower(*text) }
	}
	source := if scan.match_case { text } else { &folded }
	offset := source.index(scan.needle) or { return }
	if kind == 'label' {
		key := '${address:x}:${*text}'
		if key in scan.labels { return }
		scan.labels[key] = true
	}
	if scan.total >= scan.cursor && scan.matches.len < scan.limit {
		mut owner := function
		if owner == none && kind in ['label', 'instruction-comment'] {
			if index := s.instruction_owner(address) {
				owner = ?u64(s.program.functions[index].address)
			}
		}
		scan.matches << ProgramTextHit{
			address:          '0x${address:x}'
			function_address: if entry := owner { '0x${entry:x}' } else { '' }
			kind:             kind.clone()
			text:             program_text_excerpt(text, source, offset)
		}
	}
	scan.total++
}

fn (s &Session) search_program_labels(first int, end int, scoped bool, mut scan ProgramTextScan) {
	for i in first .. end {
		f := &s.program.functions[i]
		scan.add(s, f.address, f.address, 'label', &f.name)
		if f.demangled != f.name { scan.add(s, f.address, f.address, 'label', &f.demangled) }
	}
	for symbol in s.img.symbols {
		mut owner := ?u64(none)
		if scoped {
			f := &s.program.functions[first]
			if symbol.address != f.address && !disassembly_has_address(f, symbol.address) {
				continue
			}
			owner = ?u64(s.program.functions[first].address)
		}
		if s.img.mapping_at(symbol.address) == none { continue }
		scan.add(s, symbol.address, owner, 'label', &symbol.name)
	}
	if scoped { return }
	for subject in s.project.subjects() {
		if subject.kind != .global { continue }
		facts := s.annotations[subject.key()]
		scan.add(s, subject.address, none, 'label', &facts.name)
	}
}

fn (s &Session) search_program_comments(index int, mut scan ProgramTextScan) {
	for subject in s.project.subjects() {
		kind := project_comment_kind(subject.kind)
		if kind == '' { continue }
		facts := s.annotations[subject.key()]
		if facts.comment == '' { continue }
		mut owner := if subject.kind == .func { ?u64(subject.address) } else { none }
		if index >= 0 {
			f := &s.program.functions[index]
			in_scope := match subject.kind {
				.func { subject.address == f.address }
				.line { disassembly_has_address(f, subject.address) }
				else { false }
			}
			if !in_scope { continue }
			owner = ?u64(s.program.functions[index].address)
		}
		scan.add(s, subject.address, owner, kind, &facts.comment)
	}
}

// Search the effective presentation in a stable order. Only the requested
// page retains snippets. Decoded text comes from the same blocks as disasm.
pub fn (s &Session) search_program_text(search &ProgramTextSearch) !ProgramTextPage {
	query := search.query.trim_space()
	if query.len == 0 || query.len > 256 { return error('Enter a search term of 1 to 256 bytes.') }
	if search.cursor < 0 || search.limit < 1 || search.limit > 500 {
		return error('Invalid program text cursor or limit (1..500).')
	}
	if search.category !in ['', 'labels', 'instructions', 'comments'] {
		return error('Program text category must be labels, instructions, or comments.')
	}
	index := if entry := search.function_address {
		s.program.function_at(entry) or { return error('No function starts at 0x${entry:x}.') }
	} else {
		-1
	}
	first := if index < 0 { 0 } else { index }
	end := if index < 0 { s.program.functions.len } else { index + 1 }
	mut scan := ProgramTextScan{
		needle:     if search.match_case { query.clone() } else { utf8.to_lower(query) }
		match_case: search.match_case
		cursor:     search.cursor
		limit:      search.limit
	}
	if search.category in ['', 'labels'] {
		s.search_program_labels(first, end, index >= 0, mut scan)
	}
	if search.category in ['', 'comments'] { s.search_program_comments(index, mut scan) }
	if search.category in ['', 'instructions'] {
		for f in s.program.functions[first..end] {
			for block in f.blocks {
				for id in block.instructions {
					ins := &f.instructions[id]
					scan.add(s, ins.address, f.address, 'instruction', &ins.text)
				}
			}
		}
	}
	if search.cursor > scan.total {
		return error('Program text cursor is past the end of the results.')
	}
	return ProgramTextPage{ matches: scan.matches, total: scan.total }
}
