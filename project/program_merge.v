// SPDX-License-Identifier: MIT
module project

import json2
import time

pub struct ProgramConflict implements IClone {
pub:
	key        string
	base       string
	ours       string
	theirs     string
	resolution string
}

pub struct ProgramMerge {
pub:
	base_revision   string
	ours_revision   string
	theirs_revision string
	conflicts       []ProgramConflict
	unresolved      int
	snapshot        ProgramSnapshot
}

fn snapshot_annotations(text &string) !Project {
	mut state := Project{}
	for line in text.split_into_lines() {
		if line.trim_space() == '' || line.trim_space().starts_with('//') { continue }
		state.apply(parse_record(&line)!)
	}
	return state
}

fn annotation_cell(subject &Subject, facts &Facts, property string) string {
	value := match property {
		'name' { facts.name.clone() }
		'sig' { facts.sig.clone() }
		'type' { facts.typ.clone() }
		else { facts.comment.clone() }
	}
	if value == '' { return '' }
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
	return encode_record(&record)
}

fn program_cells(snapshot &ProgramSnapshot) !map[string]string {
	mut result := map[string]string{}
	annotations := snapshot.file_text('annotations.jsonl')
	p := snapshot_annotations(&annotations)!
	facts := p.effective()
	for subject in p.subjects() {
		state := facts[subject.key()].clone()
		if subject.kind == .field {
			// Field name/type pairs are one validated assertion and merge atomically.
			mut subset := Project{}
			for record in p.records {
				current := record.subject()!
				if current.key() == subject.key() { subset.apply(record.clone()) }
			}
			value := subset.compacted()!
			if value != '' { result['annotation:${subject.key()}'] = value }
			continue
		}
		for property in ['name', 'sig', 'type', 'comment'] {
			value := annotation_cell(&subject, &state, property.clone())
			if value != '' { result['annotation:${subject.key()}:${property}'] = value }
		}
	}
	result['types.h'] = snapshot.file_text('types.h')
	for line in snapshot.file_text('analysis.jsonl').split_into_lines() {
		if line.trim_space() == '' || line.trim_space().starts_with('//') { continue }
		record := parse_analysis_record(&line)!
		key := 'analysis:${record.key()}'
		if record.delete { result.delete(key) } else { result[key] = record.text.clone() }
	}
	for line in snapshot.file_text('bookmarks.jsonl').split_into_lines() {
		if line.trim_space() == '' { continue }
		bookmark := parse_bookmark(&line)!
		identity := json2.encode(['0x${bookmark.address:x}', bookmark.kind, bookmark.category])
		key := 'bookmark:${identity}'
		if key in result { return error('duplicate bookmark in snapshot') }
		result[key] = json2.encode(bookmark.row())
	}
	for line in snapshot.file_text('function-tags.jsonl').split_into_lines() {
		if line.trim_space() == '' { continue }
		tag := parse_function_tag(&line)!
		key := 'tag:${tag.name}'
		if key in result { return error('duplicate function tag in snapshot') }
		result[key] = json2.encode(tag)
	}
	for decision in parse_match_decisions(snapshot.file_text('matches.jsonl'))! {
		result['match:${decision.key()}'] = json2.encode(decision)
	}
	return result
}

pub fn (snapshot &ProgramSnapshot) validate_contents(abi TargetAbi) ! {
	snapshot.validate()!
	if snapshot.abi != abi.str() { return error('snapshot ABI does not match the selected target') }
	_ := program_cells(snapshot)!
	text := snapshot.file_text('annotations.jsonl')
	mut p := snapshot_annotations(&text)!
	p.types = snapshot.file_text('types.h')
	p.validate_for_target(abi)!
}

pub fn (snapshot &ProgramSnapshot) with_files(files []ProgramStateFile, by string, note string) !ProgramSnapshot {
	mut draft := ProgramSnapshot{
		...snapshot
		files:   files
		parent:  snapshot.revision.clone()
		by:      by
		note:    note
		created: time.utc().format_rfc3339()
	}
	draft.revision = draft.content_revision()
	if draft.parent == draft.revision { draft.parent = snapshot.parent.clone() }
	draft.validate()!
	return draft
}

fn snapshot_from_cells(ours &ProgramSnapshot, cells &map[string]string, by string, note string) !ProgramSnapshot {
	mut keys := cells.keys()
	keys.sort()
	mut texts := map[string][]string{}
	for key in keys {
		name := if key.starts_with('annotation:') {
			'annotations.jsonl'
		} else if key.starts_with('analysis:') {
			'analysis.jsonl'
		} else if key.starts_with('bookmark:') {
			'bookmarks.jsonl'
		} else if key.starts_with('tag:') {
			'function-tags.jsonl'
		} else if key.starts_with('match:') {
			'matches.jsonl'
		} else {
			''
		}
		if name != '' { texts[name] << (*cells)[key].trim_right('\n') }
	}
	mut files := []ProgramStateFile{}
	for name in program_state_files {
		text := if name == 'types.h' {
			(*cells)['types.h'].clone()
		} else if texts[name].len == 0 {
			''
		} else {
			texts[name].join('\n') + '\n'
		}
		files << ProgramStateFile{ name: name.clone(), present: true, text: text }
	}
	return ours.with_files(files, by, note)
}

// Merge independent annotation properties, analysis assertions, bookmarks and
// tag definitions. Conflicting type headers remain explicit whole-header choices.
// The caller must validate the candidate through pipeline.open before applying.
pub fn merge_program_snapshots(base &ProgramSnapshot, ours &ProgramSnapshot, theirs &ProgramSnapshot,
	resolutions &map[string]string, by string, note string) !ProgramMerge {
	for snapshot in [base, ours, theirs] { snapshot.validate()! }
	if base.binary_sha256 != ours.binary_sha256 || base.binary_sha256 != theirs.binary_sha256
		|| base.binary_size != ours.binary_size || base.binary_size != theirs.binary_size
		|| base.abi != ours.abi || base.abi != theirs.abi
		|| base.input_identity != ours.input_identity || base.input_identity != theirs.input_identity {
		return error('program merge requires snapshots of the same binary and target ABI')
	}
	ancestor := program_cells(base)!
	left := program_cells(ours)!
	right := program_cells(theirs)!
	mut key_set := map[string]bool{}
	for entries in [&ancestor, &left, &right] {
		for key in entries.keys() { key_set[key] = true }
	}
	mut keys := key_set.keys()
	keys.sort()
	mut merged := map[string]string{}
	mut conflicts := []ProgramConflict{}
	mut used := map[string]bool{}
	mut unresolved := 0
	for key in keys {
		a := ancestor[key].clone()
		l := left[key].clone()
		r := right[key].clone()
		mut value := ''
		if l == r {
			value = l.clone()
		} else if l == a {
			value = r.clone()
		} else if r == a {
			value = l.clone()
		} else {
			choice := (*resolutions)[key].clone()
			if choice !in ['', 'ours', 'theirs', 'base', 'delete'] {
				return error('resolution ${key} must select ours, theirs, base, or delete')
			}
			if choice == '' { unresolved++ } else { used[key] = true }
			value = match choice {
				'theirs' { r.clone() }
				'base' { a.clone() }
				'delete' { '' }
				else { l.clone() }
			}
			conflicts << ProgramConflict{ key: key.clone(), base: a.clone(), ours: l.clone(), theirs: r.clone(), resolution: choice }
		}
		if value != '' { merged[key] = value }
	}
	for key in resolutions.keys() {
		if key !in used { return error('resolution does not name a current conflict: ${key}') }
	}
	return ProgramMerge{
		base_revision:   base.revision.clone()
		ours_revision:   ours.revision.clone()
		theirs_revision: theirs.revision.clone()
		conflicts:       conflicts
		unresolved:      unresolved
		snapshot:        snapshot_from_cells(ours, &merged, by, note)!
	}
}
