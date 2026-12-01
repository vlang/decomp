// SPDX-License-Identifier: MIT
module pipeline

import encoding.utf8
import project

pub struct CommentQuery {
pub:
	query    string
	category string
	cursor   int
	limit    int = 100
}

fn project_comment_kind(kind project.SubjectKind) string {
	return match kind {
		.func { 'function-comment' }
		.line { 'instruction-comment' }
		.global { 'data-comment' }
		else { '' }
	}
}

fn comment_order(a &project.Subject, b &project.Subject) int {
	if a.address != b.address { return if a.address < b.address { -1 } else { 1 } }
	return int(a.kind) - int(b.kind)
}

// Enumerate bound comments, keeping each subject independent even at an
// address shared by a function entry and an instruction.
pub fn (s &Session) comments_page(query &CommentQuery) !ProgramTextPage {
	if query.category !in ['', 'function-comment', 'instruction-comment', 'data-comment'] {
		return error('Comment category must be function-comment, instruction-comment, or data-comment.')
	}
	if query.cursor < 0 || query.limit < 1 || query.limit > 500 {
		return error('Invalid comments cursor or limit (1..500).')
	}
	if query.query.len > 256 { return error('Filter comments with at most 256 bytes.') }
	needle := utf8.to_lower(query.query.trim_space())
	mut subjects := s.project.subjects()
	subjects.sort_with_compare(comment_order)
	mut matches := []ProgramTextHit{cap: query.limit}
	mut total := 0
	for subject in subjects {
		kind := project_comment_kind(subject.kind)
		if kind == '' || (query.category != '' && query.category != kind) { continue }
		facts := s.annotations[subject.key()]
		if facts.comment == '' { continue }
		address := '0x${subject.address:x}'
		mut folded := ''
		mut offset := 0
		if needle != '' && !address.contains(needle) {
			folded = utf8.to_lower(facts.comment)
			offset = folded.index(needle) or { continue }
		}
		if total >= query.cursor && matches.len < query.limit {
			owner := if subject.kind == .func {
				address.clone()
			} else if subject.kind == .line {
				if index := s.instruction_owner(subject.address) {
					'0x${s.program.functions[index].address:x}'
				} else {
					''
				}
			} else {
				''
			}
			matches << ProgramTextHit{
				address:          address
				function_address: owner
				kind:             kind
				text:             program_text_excerpt(&facts.comment, &folded, offset)
			}
		}
		total++
	}
	return ProgramTextPage{ matches: matches, total: total }
}
