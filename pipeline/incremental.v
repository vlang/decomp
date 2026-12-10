// SPDX-License-Identifier: MIT
// Presentation-only edits have a finite, explicit text dependency set. Changes
// to types, names shared across functions, or analysis retain the full fallback.
module pipeline

import project

pub struct MetadataEditPlan {
pub:
	safe        bool
	indices     []int
	annotations map[string]project.Facts
}

pub fn (s &Session) metadata_edit_plan(next &project.Project) MetadataEditPlan {
	if !s.has_project || !s.project.verified || !next.verified || next.sha256 != s.project.sha256 || next.input_identity != s.project.input_identity || next.types != s.project.types || next.analysis_text != s.project.analysis_text || s.project.diagnostics.len > 0 || next.diagnostics.len > 0 {
		return MetadataEditPlan{}
	}
	// A repair can remove a binding warning that was retained in the prepared
	// program. Reopen in that case so stale diagnostics disappear as well.
	mut previous_annotations := s.project.effective()
	previous_notes := bind_annotations(&s.img, &s.program, &s.project, mut previous_annotations)
	if previous_notes.len > 0 { return MetadataEditPlan{} }
	mut annotations := next.effective()
	notes := bind_annotations(&s.img, &s.program, next, mut annotations)
	if notes.len > 0 { return MetadataEditPlan{} }
	mut subjects := map[string]project.Subject{}
	for subject in s.project.subjects() { subjects[subject.key()] = subject }
	for subject in next.subjects() { subjects[subject.key()] = subject }
	mut changed := map[int]bool{}
	for key, subject in subjects {
		before := s.annotations[key].clone()
		after := annotations[key].clone()
		local_name := subject.kind in [.param, .frame]
		if before.sig != after.sig || before.typ != after.typ || before.sig_source != after.sig_source || before.type_source != after.type_source || (!local_name && (before.name != after.name || before.name_source != after.name_source)) {
			return MetadataEditPlan{}
		}
		if before.comment == after.comment && before.name == after.name { continue }
		if subject.kind == .field { return MetadataEditPlan{} }
		for index, function in s.program.functions {
			match subject.kind {
				.func, .param, .frame {
					if function.address == subject.address { changed[index] = true }
				}
				.line {
					// Shared/tail-merged instructions can occur in more than one body.
					for instruction in function.instructions {
						if instruction.address == subject.address {
							changed[index] = true
							break
						}
					}
				}
				.global {
					for reference in function.references {
						if reference.target == subject.address {
							changed[index] = true
							break
						}
					}
				}
				else { return MetadataEditPlan{} }
			}
		}
	}
	mut indices := changed.keys()
	indices.sort()
	return MetadataEditPlan{ safe: true, indices: indices, annotations: annotations }
}

pub fn (mut s Session) publish_metadata(next project.Project, plan &MetadataEditPlan) ! {
	if !plan.safe { return error('metadata edit requires full reanalysis') }
	s.annotations = plan.annotations.clone()
	s.project = next
}
