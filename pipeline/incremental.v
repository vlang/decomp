// SPDX-License-Identifier: MIT
// Display-only changes retain machine facts and invalidate their actual readers.
module pipeline

import project

pub struct DisplayRefresh {
pub:
	supported bool
	functions []int
	subjects  int
}

// apply_display_project publishes only after validation. Changes to prototypes,
// layouts, global/function identifiers or analysis assumptions deliberately take
// the full preparation path: these can affect interprocedural fixed points and
// identifier collisions. Local names and comments cannot change those facts.
pub fn (mut s Session) apply_display_project(next project.Project) !DisplayRefresh {
	if !s.has_project || !next.verified || !s.project.verified || next.path != s.project.path
		|| next.sha256 != s.project.sha256 || next.types != s.project.types
		|| next.analysis_text != s.project.analysis_text || next.diagnostics.len > 0 {
		return DisplayRefresh{}
	}
	mut facts := next.effective()
	notes := bind_annotations(&s.img, &s.program, &next, mut facts)
	if notes.len > 0 { return DisplayRefresh{} }
	mut subjects := map[string]project.Subject{}
	for subject in s.project.subjects() { subjects[subject.key()] = subject.clone() }
	for subject in next.subjects() { subjects[subject.key()] = subject.clone() }
	mut changed := []project.Subject{}
	for key, subject in subjects {
		old := s.annotations[key].clone()
		current := facts[key].clone()
		if old == current { continue }
		// Field comments are embedded in the bound type library and shared
		// declarations, so even a comment-only change needs those rebuilt.
		if subject.kind == .field || old.sig != current.sig || old.typ != current.typ
			|| (old.name != current.name && subject.kind !in [.param, .frame]) {
			return DisplayRefresh{}
		}
		changed << subject.clone()
	}
	// Only unchanged type-bearing facts may be checked against the retained
	// library. A changed field layout must be rebound from the original header.
	next.validate_with_types(&s.types)!
	mut affected := map[int]bool{}
	for subject in changed {
		match subject.kind {
			.func, .param, .frame {
				for i, function in s.program.functions {
					if function.address == subject.address { affected[i] = true }
				}
			}
			.line {
				// A shared instruction can belong to more than one recovered body.
				for i, function in s.program.functions {
					if function.instructions.any(it.address == subject.address) {
						affected[i] = true
					}
				}
			}
			.global {
				for i, function in s.program.functions {
					if function.references.any(it.target == subject.address) { affected[i] = true }
				}
			}
			.field, .none { return DisplayRefresh{} }
		}
	}
	mut functions := affected.keys()
	functions.sort()
	s.annotations = facts
	s.project = next
	return DisplayRefresh{ supported: true, functions: functions, subjects: changed.len }
}
