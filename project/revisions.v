// SPDX-License-Identifier: MIT
module project

import crypto.sha256
import json2
import os
import time

pub struct ProjectSnapshot implements IClone {
pub:
	binary_sha256 string
	binary_size   u64
	loader        string
	annotations   string
	analysis      string
	types         string
	bookmarks     string
	tags          string
}

pub struct ProjectRevision implements IClone {
pub:
	format   int = 1
	id       string
	parent   string
	merged   string
	created  string
	by       string
	note     string
	snapshot ProjectSnapshot
}

pub fn (s &ProjectSnapshot) revision() string {
	return sha256.sum(json2.encode(s).bytes()).hex()
}

fn revision_digest(r &ProjectRevision) string {
	content := json2.encode([r.parent, r.merged, r.created, r.by, r.note, r.snapshot.revision()])
	return sha256.sum(content.bytes()).hex()
}

fn valid_revision_id(id &string) bool {
	return id.len == 64 && id.bytes().all(it.is_hex_digit())
}

pub fn (p &Project) snapshot() !ProjectSnapshot {
	p.ensure_current_generation()!
	if !p.verified { return error('project revisions require the original binary') }
	if p.diagnostics.len > 0 { return error('repair invalid project records before checkpointing') }
	result := ProjectSnapshot{
		binary_sha256: p.sha256.clone()
		binary_size:   p.size
		loader:        read_bounded(regular_project_file(&p.path, 'loader.json')!, 65536, true)!
		annotations:   read_bounded(regular_project_file(&p.path, 'annotations.jsonl')!, annotation_bytes_limit, true)!
		analysis:      read_bounded(regular_project_file(&p.path, 'analysis.jsonl')!, analysis_bytes_limit, true)!
		types:         read_bounded(regular_project_file(&p.path, 'types.h')!, type_header_limit, true)!
		bookmarks:     read_bounded(regular_project_file(&p.path, bookmark_file)!, bookmark_bytes_limit, true)!
		tags:          read_bounded(regular_project_file(&p.path, function_tags_file)!, function_tags_limit, true)!
	}
	p.ensure_current_generation()!
	return result
}

// Parsing a snapshot never consults mutable project files. This is also the
// validation boundary for imported revision files and interrupted transactions.
pub fn (s &ProjectSnapshot) project(path &string) !Project {
	if !valid_revision_id(&s.binary_sha256) { return error('invalid revision binary SHA-256') }
	if s.annotations.len > annotation_bytes_limit || s.analysis.len > analysis_bytes_limit
		|| s.types.len > type_header_limit || s.bookmarks.len > bookmark_bytes_limit
		|| s.tags.len > function_tags_limit || s.loader.len > 65536 {
		return error('project revision exceeds a project file limit')
	}
	mut p := Project{ path: path.clone(), sha256: s.binary_sha256.clone(), size: s.binary_size, verified: true, types: s.types.clone(), analysis_text: s.analysis.clone() }
	for line in s.annotations.split_into_lines() {
		if line.trim_space().len == 0 || line.trim_space().starts_with('//') { continue }
		p.apply(parse_record(&line)!)
	}
	for i, line in s.analysis.split_into_lines() {
		if line.trim_space().len == 0 || line.trim_space().starts_with('//') { continue }
		mut record := parse_analysis_record(&line)!
		record.line = i + 1
		p.analysis_records << record
	}
	mut seen := map[string]bool{}
	for line in s.bookmarks.split_into_lines() {
		if line.trim_space().len == 0 { continue }
		bookmark := parse_bookmark(&line)!
		key := json2.encode([bookmark.address.str(), bookmark.kind, bookmark.category])
		if key in seen { return error('duplicate bookmark in revision') }
		seen[key] = true
	}
	seen = map[string]bool{}
	for line in s.tags.split_into_lines() {
		if line.trim_space().len == 0 { continue }
		tag := parse_function_tag(&line)!
		if tag.name in seen { return error('duplicate function tag in revision') }
		seen[tag.name.clone()] = true
	}
	if s.loader.len > 0 { validate_json_keys(&s.loader)! }
	return p
}

pub fn (s &ProjectSnapshot) validate(abi TargetAbi) ! {
	empty := ''
	p := s.project(&empty)!
	p.validate_for_target(abi)!
}

pub fn read_project_revision(path &string) !ProjectRevision {
	text := read_bounded(*path, 400 * 1024 * 1024, false)!
	validate_json_keys(&text)!
	revision := json2.decode[ProjectRevision](text)!
	if revision.format != 1 || revision.id != revision_digest(&revision) {
		return error('unsupported or corrupted project revision')
	}
	for parent in [revision.parent, revision.merged] {
		if parent.len > 0 && !valid_revision_id(&parent) { return error('invalid parent revision') }
	}
	_ := revision.snapshot.project(path)!
	return revision
}

pub fn (r &ProjectRevision) export(path &string) ! {
	if os.exists(*path) { return error('revision output already exists: ${*path}') }
	os.write_file(*path, json2.encode(r) + '\n')!
}

// Retain an exchanged revision without changing the local branch head. Merge
// provenance remains usable after the original exchange file is removed.
pub fn (p &Project) retain_revision(revision &ProjectRevision) ! {
	if !p.verified || revision.format != 1 || revision.id != revision_digest(revision)
		|| revision.snapshot.binary_sha256 != p.sha256 || revision.snapshot.binary_size != p.size {
		return error('revision does not belong to this verified project')
	}
	dir := os.join_path(p.path, '.history')
	if os.is_link(dir) { return error('project history must be a regular directory') }
	os.mkdir_all(dir.clone())!
	object := os.join_path(dir, '${revision.id}.json')
	if os.exists(object) {
		existing := read_project_revision(&object)!
		if existing.id != revision.id { return error('history object has an unexpected id') }
	} else {
		temporary := '${object}.${os.getpid()}.tmp'
		os.write_file(temporary.clone(), json2.encode(revision) + '\n')!
		replace_project_file(&temporary, &object)!
	}
}

fn history_head(path &string) !string {
	text := read_bounded(os.join_path(*path, '.history', 'HEAD'), 128, true)!
	id := text.trim_space()
	if id.len > 0 && !valid_revision_id(&id) { return error('invalid project history HEAD') }
	return id
}

// Caller holds the project edit lock. A revision object is immutable and HEAD
// is replaced last, so an interrupted checkpoint only leaves an unused object.
pub fn (p &Project) checkpoint(by &string, note &string, merged &string, abi TargetAbi) !ProjectRevision {
	if by.len > 1024 || note.len > 65536 { return error('revision provenance is too long') }
	if merged.len > 0 && !valid_revision_id(merged) { return error('invalid merged revision id') }
	snapshot := p.snapshot()!
	snapshot.validate(abi)!
	parent := history_head(&p.path)!
	previous := ProjectRevision{ parent: parent, merged: merged.clone(), created: time.utc().format_rfc3339(), by: by.clone(), note: note.clone(), snapshot: snapshot }
	id := revision_digest(&previous)
	revision := ProjectRevision{ id: id, parent: previous.parent.clone(), merged: previous.merged.clone(), created: previous.created.clone(), by: previous.by.clone(), note: previous.note.clone(), snapshot: previous.snapshot.clone() }
	p.retain_revision(&revision)!
	dir := os.join_path(p.path, '.history')
	head := os.join_path(dir, 'HEAD')
	tmp := os.join_path(dir, 'HEAD.${os.getpid()}.tmp')
	os.write_file(tmp, revision.id + '\n')!
	replace_project_file(&tmp, &head)!
	return revision
}

pub fn project_history(path &string, limit int) ![]ProjectRevision {
	if limit < 1 || limit > 1000 { return error('history limit must be 1..1000') }
	mut id := history_head(path)!
	mut result := []ProjectRevision{}
	mut seen := map[string]bool{}
	for id.len > 0 && result.len < limit {
		if id in seen { return error('cycle in project history') }
		seen[id] = true
		file := os.join_path(*path, '.history', '${id}.json')
		revision := read_project_revision(&file)!
		if revision.id != id { return error('project history object has the wrong id') }
		id = revision.parent.clone()
		result << revision
	}
	return result
}
