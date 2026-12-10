// SPDX-License-Identifier: MIT
module pipeline

import project

pub struct TransferRow implements IClone {
pub:
	from     string
	to       string
	property string
	value    string
	existing string
	evidence string
	code     string
pub mut:
	status string
	reason string
}

pub struct TransferReport {
pub:
	source      string
	destination string
	planned     int
	rows        []TransferRow
pub mut:
	written  int
	revision string
}

pub struct TransferPlan {
pub:
	types   string
	records []project.Annotation
pub mut:
	report TransferReport
}

struct TransferMatch implements IClone {
	after    u64
	status   string
	evidence string
	code     string
}

fn transfer_matches(comparison &ProgramComparison, mut matches map[u64]TransferMatch) {
	for row in comparison.functions {
		left := row.before or { continue }
		matches[left.va] = TransferMatch{
			after:    if right := row.after { right.va } else { u64(0) }
			status:   row.status.clone()
			evidence: row.evidence.clone()
			code:     row.code.clone()
		}
	}
}

// A shared instruction has no unique address translation between functions.
fn transfer_line_owners(s &Session) map[u64]int {
	mut owners := map[u64]int{}
	for i, function in s.program.functions {
		for ins in function.instructions {
			previous := owners[ins.address] or { i }
			owners[ins.address] = if previous == i { i } else { -1 }
		}
	}
	return owners
}

fn transfer_types_match(source &project.Project, destination &project.Project, left &map[string]project.Facts, right &map[string]project.Facts) bool {
	if source.types.trim_space() != destination.types.trim_space() { return false }
	for state in [left, right] {
		for key, facts in *state {
			if !key.starts_with('field:') || facts.name.len == 0 || facts.typ.len == 0 { continue }
			if left[key].name != right[key].name || left[key].typ != right[key].typ { return false }
		}
	}
	return true
}

struct TransferProperty implements IClone {
	key    string
	value  string
	source project.Provenance
}

fn transfer_properties(facts &project.Facts) []TransferProperty {
	return [
		TransferProperty{ key: 'name', value: facts.name.clone(), source: facts.name_source.clone() },
		TransferProperty{ key: 'sig', value: facts.sig.clone(), source: facts.sig_source.clone() },
		TransferProperty{ key: 'type', value: facts.typ.clone(), source: facts.type_source.clone() },
		TransferProperty{ key: 'comment', value: facts.comment.clone(), source: facts.comment_source.clone() },
	]
}

fn annotation_property_value(facts &project.Facts, key &string) string {
	return match *key {
		'name' { facts.name.clone() }
		'sig' { facts.sig.clone() }
		'type' { facts.typ.clone() }
		else { facts.comment.clone() }
	}
}

struct TransferTarget implements IClone {
	owner        int = -1
	subject      project.Subject
	pair         TransferMatch
	import_thunk bool
	reason       string
	source_size  u64
	target_size  u64
}

fn transfer_target(before &Session, after &Session, subject &project.Subject, matches &map[u64]TransferMatch, source_lines &map[u64]int, destination_lines &map[u64]int) TransferTarget {
	if subject.kind !in [.func, .param, .frame, .line] {
		return TransferTarget{ reason: 'subject has no function-relative mapping' }
	}
	owner := if subject.kind == .line {
		source_lines[subject.address] or { -1 }
	} else {
		before.program.function_at(subject.address) or { -1 }
	}
	if owner < 0 { return TransferTarget{ reason: 'source has no unique function owner' } }
	source := before.program.functions[owner].address
	matched := matches[source] or { return TransferTarget{ reason: 'source function has no match' } }
	if matched.status != 'matched' {
		return TransferTarget{
			pair:   matched.clone()
			reason: if matched.status == 'ambiguous' {
				'function match is ambiguous'
			} else {
				'source function has no match'
			}
		}
	}
	mut address := matched.after
	if subject.kind == .line {
		if matched.code != 'identical_bytes' {
			return TransferTarget{ pair: matched.clone(), reason: 'instruction mapping needs identical code' }
		}
		address += subject.address - source
		found := destination_lines[address] or { -1 }
		if found < 0 || after.program.functions[found].address != matched.after {
			return TransferTarget{ pair: matched.clone(), reason: 'destination has no unique matching instruction' }
		}
	}
	return TransferTarget{
		owner:        owner
		subject:      project.Subject{ kind: subject.kind, address: address, index: subject.index, offset: subject.offset, record: subject.record.clone() }
		pair:         matched
		import_thunk: before.program.functions[owner].import_thunk
	}
}

fn transfer_reason(target &TransferTarget, property &TransferProperty, typing &TransferTyping, fingerprint &string, size u64) string {
	if target.reason.len > 0 { return target.reason.clone() }
	if target.subject.kind == .global {
		return global_transfer_reason(target, property, typing)
	}
	if target.import_thunk && target.subject.kind == .func && property.key == 'name' {
		return 'source is an import thunk named by its import'
	}
	if (property.source.fp.len > 0 && property.source.fp.to_lower() != *fingerprint) || (property.source.size or { size }) != size {
		return 'source fingerprint or size is stale'
	}
	if target.pair.code != 'identical_bytes' && (target.subject.kind != .func || property.key == 'sig' || target.pair.evidence !in [
		'symbol',
		'user_accepted',
	]) {
		return 'property needs identical code'
	}
	if !typing.compatible(property) {
		return 'referenced type declarations or field layouts differ'
	}
	return ''
}

// Plan against unannotated discovery sessions and separately verified projects.
// Assertions never supply evidence that their own source and target coincide.
pub fn transfer_annotations(before &Session, after &Session, source &project.Project, destination &project.Project) !TransferPlan {
	if !source.verified || !destination.verified {
		return error('transfer requires verified projects')
	}
	decisions := destination.match_decisions()!
	comparison := if decisions.len == 0 {
		compare(before, after)!
	} else {
		compare_reviewed(before, after, &decisions)!
	}
	target_abi := image_project_abi(&after.img)
	types := source.bound_types_for_target(target_abi)!
	destination.validate_for_target(target_abi)!
	left := source.effective()
	right := destination.effective()
	mut pending := project.Project{ types: destination.types.clone(), records: destination.records.clone() }
	mut rows := []TransferRow{}
	transfer_header(source, mut pending, target_abi, mut rows)!
	mut records := transfer_fields(source, destination, &left, &right, target_abi, mut pending, mut rows)!
	target_types := pending.bound_types_for_target(target_abi)!
	final_facts := pending.effective()
	typing := TransferTyping{ before: &types, after: &target_types, identical: transfer_types_match(source, &pending, &left, &final_facts) }
	mut matches := map[u64]TransferMatch{}
	transfer_matches(&comparison, mut matches)
	subjects := source.subjects()
	mut globals := map[u64]TransferTarget{}
	if subjects.any(it.kind == .global) { transfer_global_targets(before, after, mut globals) }
	has_lines := subjects.any(it.kind == .line)
	source_lines := if has_lines { transfer_line_owners(before) } else { map[u64]int{} }
	destination_lines := if has_lines { transfer_line_owners(after) } else { map[u64]int{} }
	for subject in subjects {
		if subject.kind == .field { continue }
		from := subject.key()
		facts := left[from].clone()
		if facts.name.len == 0 && facts.sig.len == 0 && facts.typ.len == 0 && facts.comment.len == 0 {
			continue
		}
		target := if subject.kind == .global {
			globals[subject.address] or { TransferTarget{ reason: 'source address has no eligible object symbol' } }
		} else {
			transfer_target(before, after, &subject, &matches, &source_lines, &destination_lines)
		}
		to := if target.reason == '' { target.subject.key() } else { '' }
		existing := right[to].clone()
		fingerprint, size := if target.owner >= 0 {
			function_fingerprint(&before.program.functions[target.owner])
		} else {
			'', u64(0)
		}
		for property in transfer_properties(&facts) {
			if property.value.len == 0 { continue }
			mut reason := transfer_reason(&target, &property, &typing, &fingerprint, size)
			previous := annotation_property_value(&existing, &property.key)
			mut status := 'skipped'
			if reason.len == 0 {
				if previous == property.value {
					status = 'unchanged'
				} else if previous.len > 0 {
					status = 'conflict'
					reason = 'destination already has this property'
				} else {
					props := {
						property.key.clone(): property.value.clone()
					}
					record := project.new_annotation(&target.subject, &props, false, &property.source.by, &property.source.note)!
					if bound := after.bind_annotation(&record) {
						records << bound
						status = 'ready'
					} else {
						reason = err.msg()
					}
				}
			}
			rows << TransferRow{ from: from.clone(), to: to.clone(), property: property.key.clone(), value: property.value.clone(), existing: previous, evidence: target.pair.evidence.clone(), code: target.pair.code.clone(), status: status, reason: reason }
		}
	}
	changed_types := pending.types != destination.types
	return TransferPlan{
		types:   if changed_types { pending.types.clone() } else { '' }
		report:  TransferReport{ source: source.path.clone(), destination: destination.path.clone(), planned: records.len + int(changed_types), rows: rows }
		records: records
	}
}
