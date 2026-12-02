// SPDX-License-Identifier: MIT
module project

import json2

pub struct ProjectMergeConflict {
pub:
	key      string
	base     string
	local    string
	incoming string
	choice   string
}

pub struct ProjectMergePlan {
pub:
	revision   string
	result     ProjectSnapshot
	changed    []string
	conflicts  []ProjectMergeConflict
	unresolved int
}

fn snapshot_entries(snapshot &ProjectSnapshot) !map[string]string {
	empty := ''
	p := snapshot.project(&empty)!
	state := p.effective()
	mut entries := map[string]string{}
	entries['types.h'] = snapshot.types.clone()
	for subject in p.subjects() {
		facts := state[subject.key()].clone()
		if subject.kind == .field {
			// A field's name/type pair is atomic in the project format. Preserve
			// its original provenance and partial-retraction representation.
			mut selected := Project{}
			for record in p.records {
				current := record.subject()!
				if current.key() == subject.key() { selected.apply(record.clone()) }
			}
			text := selected.compacted()!
			if text.len > 0 { entries['annotation/${subject.key()}/field'] = text }
			continue
		}
		for property in ['name', 'sig', 'type', 'comment'] {
			value := match property {
				'name' { facts.name.clone() }
				'sig' { facts.sig.clone() }
				'type' { facts.typ.clone() }
				else { facts.comment.clone() }
			}
			if value.len == 0 { continue }
			source := match property {
				'name' { facts.name_source.clone() }
				'sig' { facts.sig_source.clone() }
				'type' { facts.type_source.clone() }
				else { facts.comment_source.clone() }
			}
			record := Annotation{
				target:   subject.clone()
				name:     if property == 'name' { value.clone() } else { '' }
				sig:      if property == 'sig' { value.clone() } else { '' }
				typ:      if property == 'type' { value.clone() } else { '' }
				comment:  if property == 'comment' { value.clone() } else { '' }
				by:       source.by.clone()
				note:     source.note.clone()
				fp:       source.fp.clone()
				size:     source.size
				metadata: source.metadata
			}
			entries['annotation/${subject.key()}/${property}'] = encode_record(&record)
		}
	}
	for record in p.effective_analysis() {
		entries['analysis/${record.key()}'] = record.text.clone()
	}
	for line in snapshot.bookmarks.split_into_lines() {
		if line.trim_space().len == 0 { continue }
		bookmark := parse_bookmark(&line)!
		key := json2.encode([bookmark.address.str(), bookmark.kind, bookmark.category])
		entries['bookmark/${key}'] = json2.encode(bookmark.row())
	}
	for line in snapshot.tags.split_into_lines() {
		if line.trim_space().len == 0 { continue }
		tag := parse_function_tag(&line)!
		entries['tag/${tag.name}'] = json2.encode(tag)
	}
	return entries
}

// The caller supplies local/incoming/base/delete choices for individual
// conflicts. Unmentioned conflicts remain visible and cannot be applied.
pub fn merge_project_snapshots(base &ProjectSnapshot, local &ProjectSnapshot, incoming &ProjectSnapshot,
	resolutions &map[string]string, abi TargetAbi) !ProjectMergePlan {
	for other in [base, incoming] {
		if other.binary_sha256 != local.binary_sha256 || other.binary_size != local.binary_size
			|| other.loader != local.loader {
			return error('project merge requires the same binary and loader configuration')
		}
	}
	base.validate(abi)!
	local.validate(abi)!
	incoming.validate(abi)!
	ancestor := snapshot_entries(base)!
	ours := snapshot_entries(local)!
	theirs := snapshot_entries(incoming)!
	mut all := map[string]bool{}
	for state in [&ancestor, &ours, &theirs] {
		for key, _ in *state { all[key.clone()] = true }
	}
	mut keys := all.keys()
	keys.sort()
	mut merged := map[string]string{}
	mut conflicts := []ProjectMergeConflict{}
	mut changed := []string{}
	mut used := map[string]bool{}
	mut unresolved := 0
	for key in keys {
		previous := ancestor[key].clone()
		left := ours[key].clone()
		right := theirs[key].clone()
		mut value := left.clone()
		if left == right || right == previous {
			value = left.clone()
		} else if left == previous {
			value = right.clone()
		} else {
			choice := (*resolutions)[key].clone()
			if choice.len > 0 { used[key.clone()] = true }
			value = match choice {
				'local', '' { left.clone() }
				'incoming' { right.clone() }
				'base' { previous.clone() }
				'delete' { '' }
				else {
					return error('invalid resolution for ${key}; choose local, incoming, base, or delete')
				}
			}
			if choice.len == 0 { unresolved++ }
			conflicts << ProjectMergeConflict{ key: key.clone(), base: previous.clone(), local: left.clone(), incoming: right.clone(), choice: choice }
		}
		if value != left { changed << key.clone() }
		if value.len > 0 { merged[key.clone()] = value }
	}
	for key, _ in *resolutions {
		if key !in used {
			return error('resolution ${key} is not a current conflict; preview again')
		}
	}
	mut annotations := []string{}
	mut analysis := []string{}
	mut bookmarks := []string{}
	mut tags := []string{}
	for key in keys {
		value := merged[key].clone()
		if value.len == 0 { continue }
		if key.starts_with('annotation/') { annotations << value.trim_space() }
		if key.starts_with('analysis/') { analysis << value.clone() }
		if key.starts_with('bookmark/') { bookmarks << value.clone() }
		if key.starts_with('tag/') { tags << value.clone() }
	}
	result := ProjectSnapshot{
		binary_sha256: local.binary_sha256.clone()
		binary_size:   local.binary_size
		loader:        local.loader.clone()
		types:         merged['types.h'].clone()
		annotations:   if annotations.len > 0 { annotations.join('\n') + '\n' } else { '' }
		analysis:      if analysis.len > 0 { analysis.join('\n') + '\n' } else { '' }
		bookmarks:     if bookmarks.len > 0 { bookmarks.join('\n') + '\n' } else { '' }
		tags:          if tags.len > 0 { tags.join('\n') + '\n' } else { '' }
	}
	if unresolved == 0 { result.validate(abi)! }
	return ProjectMergePlan{ revision: local.revision(), result: result, changed: changed, conflicts: conflicts, unresolved: unresolved }
}
