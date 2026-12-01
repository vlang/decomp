// SPDX-License-Identifier: MIT
module pipeline

import project

struct FieldTransfer implements IClone {
	records []project.Annotation
	first   int
	end     int
}

fn transfer_header(source &project.Project, mut pending project.Project, abi project.TargetAbi, mut rows []TransferRow) ! {
	if !project.has_type_declarations(&source.types)! { return }
	mut row := TransferRow{ from: 'types.h', to: 'types.h', property: 'declarations', value: source.types.clone(), evidence: 'type_declarations', status: 'unchanged' }
	merged := project.merge_type_headers(&source.types, &pending.types, abi) or {
		row.status = 'conflict'
		row.reason = err.msg()
		rows << row
		return
	}
	if merged.len > 0 {
		original := pending.types.clone()
		pending.types = merged
		pending.validate_for_target(abi) or {
			pending.types = original
			row.status = 'conflict'
			row.reason = err.msg()
			rows << row
			return
		}
		row.status = 'ready'
	}
	rows << row
}

fn field_row(subject &project.Subject, key string, value &string, existing &string, status &string, reason &string) TransferRow {
	address := subject.key()
	return TransferRow{ from: address.clone(), to: address, property: key, value: value.clone(), existing: existing.clone(), evidence: 'field_offset', status: status.clone(), reason: reason.clone() }
}

fn plan_field(subject &project.Subject, facts &project.Facts, existing &project.Facts, left &project.TypeLibrary, right &project.TypeLibrary, mut rows []TransferRow) !FieldTransfer {
	first := rows.len
	mut records := []project.Annotation{}
	mut status := 'skipped'
	mut reason := ''
	if facts.name.len == 0 || facts.typ.len == 0 {
		reason = 'source field needs an active name and type'
	} else if !project.same_named_type(left, right, &subject.record) || !project.same_annotation_type(&facts.typ, left, right) {
		status = 'conflict'
		reason = 'field or containing structure has a different declared layout'
	} else if existing.name == facts.name && existing.typ == facts.typ {
		status = 'unchanged'
	} else if existing.name.len > 0 || existing.typ.len > 0 {
		status = 'conflict'
		reason = 'destination already has a different field assertion'
	} else {
		props := {
			'name': facts.name.clone()
			'type': facts.typ.clone()
		}
		records << project.new_annotation(subject, &props, false, &facts.type_source.by, &facts.type_source.note)!
		status = 'ready'
	}
	if facts.name.len > 0 {
		rows << field_row(subject, 'name', &facts.name, &existing.name, &status, &reason)
	}
	if facts.typ.len > 0 {
		rows << field_row(subject, 'type', &facts.typ, &existing.typ, &status, &reason)
	}
	if facts.comment.len > 0 {
		if existing.comment == facts.comment {
			status = 'unchanged'
			reason = ''
		} else if existing.comment.len > 0 {
			status = 'conflict'
			reason = 'destination already has this property'
		} else if reason.len == 0 {
			props := {
				'comment': facts.comment.clone()
			}
			records << project.new_annotation(subject, &props, false, &facts.comment_source.by, &facts.comment_source.note)!
			status = 'ready'
		}
		rows << field_row(subject, 'comment', &facts.comment, &existing.comment, &status, &reason)
	}
	return FieldTransfer{ records: records, first: first, end: rows.len }
}

fn transfer_fields(source &project.Project, destination &project.Project, left &map[string]project.Facts, right &map[string]project.Facts, abi project.TargetAbi, mut pending project.Project, mut rows []TransferRow) ![]project.Annotation {
	source_header := project.parse_types_for_target(&source.types, abi)!
	target_header := project.parse_types_for_target(&pending.types, abi)!
	mut proposals := []FieldTransfer{}
	mut records := []project.Annotation{}
	for subject in source.subjects() {
		if subject.kind != .field { continue }
		key := subject.key()
		facts := left[key].clone()
		existing := right[key].clone()
		proposal := plan_field(&subject, &facts, &existing, &source_header, &target_header, mut rows)!
		if proposal.records.len == 0 { continue }
		records << proposal.records.clone()
		proposals << proposal
	}
	if records.len == 0 { return records }
	pending.records << records.clone()
	pending.validate_for_target(abi) or {
		// Overlapping fields may block a batch. Keep the independently valid
		// groups in the same deterministic order used to bind project fields.
		pending.records = destination.records.clone()
		records.clear()
		for proposal in proposals {
			previous := pending.records.len
			pending.records << proposal.records.clone()
			pending.validate_for_target(abi) or {
				pending.records.trim(previous)
				for i in proposal.first .. proposal.end {
					if rows[i].status == 'ready' {
						rows[i].status = 'conflict'
						rows[i].reason = err.msg()
					}
				}
				continue
			}
			records << proposal.records.clone()
		}
	}
	return records
}

struct TransferTyping {
	before    &project.TypeLibrary
	after     &project.TypeLibrary
	identical bool
}

fn (t &TransferTyping) compatible(property &TransferProperty) bool {
	if t.identical { return true }
	return match property.key {
		'type' { project.same_annotation_type(&property.value, t.before, t.after) }
		'sig' { project.same_annotation_signature(&property.value, t.before, t.after) }
		else { true }
	}
}
