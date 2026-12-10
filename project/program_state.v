// SPDX-License-Identifier: MIT
// Portable, content-addressed program revisions and recoverable multi-file edits.
module project

import crypto.sha256
import json2
import os
import time
import toml

const program_state_files = ['annotations.jsonl', 'types.h', 'analysis.jsonl', 'bookmarks.jsonl',
	'function-tags.jsonl', 'matches.jsonl']
const program_snapshot_limit = 320 * 1024 * 1024

pub struct ProgramStateFile implements IClone {
pub:
	name    string
	present bool
	text    string
}

pub struct ProgramSnapshot implements IClone {
pub:
	format         string = 'decomp-program-snapshot'
	version        int    = 1
	binary_sha256  string
	binary_size    u64
	abi            string
	input_identity string
	by             string
	note           string
	created        string
	files          []ProgramStateFile
pub mut:
	revision string
	parent   string
}

pub struct ProgramRevision {
pub:
	revision string
	parent   string
	by       string
	note     string
	created  string
}

fn valid_revision(text &string) bool {
	return text.len == 64 && text.bytes().all(it.is_hex_digit())
}

fn program_file_limit(name string) u64 {
	return match name {
		'annotations.jsonl' { annotation_bytes_limit }
		'types.h' { type_header_limit }
		else { 16 * 1024 * 1024 }
	}
}

fn (snapshot &ProgramSnapshot) content_revision() string {
	// Length-delimited fields keep identity independent of JSON formatting and metadata.
	mut digest := sha256.new()
	for text in [snapshot.binary_sha256, snapshot.binary_size.str(), snapshot.abi,
		snapshot.input_identity] {
		digest.write('${text.len}:'.bytes()) or { panic(err) }
		digest.write(text.bytes()) or { panic(err) }
	}
	for file in snapshot.files {
		for text in [file.name, file.present.str(), file.text] {
			digest.write('${text.len}:'.bytes()) or { panic(err) }
			digest.write(text.bytes()) or { panic(err) }
		}
	}
	return digest.sum([]u8{}).hex()
}

pub fn (snapshot &ProgramSnapshot) file_text(name string) string {
	for file in snapshot.files { if file.name == name { return file.text.clone() } }
	return ''
}

pub fn (snapshot &ProgramSnapshot) validate() ! {
	if snapshot.format != 'decomp-program-snapshot' || snapshot.version != 1 {
		return error('unsupported program snapshot format')
	}
	if !valid_revision(&snapshot.binary_sha256) || !valid_revision(&snapshot.revision) {
		return error('program snapshot needs SHA-256 binary and state revisions')
	}
	if snapshot.parent != '' && (!valid_revision(&snapshot.parent) || snapshot.parent == snapshot.revision) {
		return error('invalid parent revision')
	}
	if snapshot.input_identity != '' && !valid_revision(&snapshot.input_identity) {
		return error('invalid snapshot input interpretation identity')
	}
	if snapshot.abi !in ['sysv_amd64', 'win64', 'aapcs64', 'darwin_arm64', 'windows_arm64'] {
		return error('unsupported snapshot target ABI ${snapshot.abi}')
	}
	if snapshot.files.len != program_state_files.len { return error('incomplete program snapshot') }
	for i, file in snapshot.files {
		if file.name != program_state_files[i] {
			return error('unexpected snapshot file ${file.name}')
		}
		if u64(file.text.len) > program_file_limit(file.name) {
			return error('${file.name} exceeds the program file limit')
		}
		if !file.present && file.text != '' { return error('absent snapshot file contains data') }
	}
	if snapshot.content_revision() != snapshot.revision {
		return error('program snapshot revision mismatch')
	}
	if snapshot.by.len > 4096 || snapshot.note.len > 65536 || snapshot.created.len > 128 {
		return error('program snapshot metadata is too long')
	}
}

pub fn read_program_snapshot(path &string) !ProgramSnapshot {
	text := read_bounded(*path, program_snapshot_limit, false)!
	_ := project_json(&text)!
	snapshot := json2.decode[ProgramSnapshot](text, strict: true)!
	snapshot.validate()!
	return snapshot
}

pub fn (snapshot &ProgramSnapshot) write(path &string) ! {
	snapshot.validate()!
	if os.exists(*path) || os.is_link(*path) {
		return error('snapshot output already exists: ${*path}')
	}
	text := json2.encode(snapshot)
	if text.len > program_snapshot_limit {
		return error('encoded program snapshot exceeds 320 MiB')
	}
	os.write_file(*path, text)!
}

// Readers reject a pending transaction and detect a publish that overlaps a load.
// This prevents a crash or concurrent restore from exposing mixed project files.
fn program_read_epoch(path &string) !string {
	journal := regular_project_file(path, '.program-transaction.json')!
	if os.exists(journal) {
		return error('program state has an unfinished transaction; run decomp workspace recover BINARY')
	}
	epoch := regular_project_file(path, '.program-epoch')!
	return read_bounded(epoch, 1024, true)
}

fn (p &Project) snapshot_files() ![]ProgramStateFile {
	mut files := []ProgramStateFile{cap: program_state_files.len}
	for name in program_state_files {
		path := regular_project_file(&p.path, name.clone())!
		files << ProgramStateFile{
			name:    name.clone()
			present: os.exists(path)
			text:    read_bounded(path, program_file_limit(name), true)!
		}
	}
	return files
}

// Call under the project edit lock for a consistent revision of all state files.
pub fn (p &Project) snapshot(abi TargetAbi, by string, note string) !ProgramSnapshot {
	if !p.verified { return error('program revisions require the matching binary') }
	_ := program_read_epoch(&p.path)!
	files := p.snapshot_files()!
	head := regular_project_file(&p.path, '.program-head')!
	parent := read_bounded(head, 1024, true)!.trim_space()
	mut draft := ProgramSnapshot{
		binary_sha256:  p.sha256.clone()
		binary_size:    p.size
		abi:            abi.str()
		input_identity: p.input_identity.clone()
		parent:         parent
		by:             by
		note:           note
		created:        time.utc().format_rfc3339()
		files:          files
	}
	draft.revision = draft.content_revision()
	if draft.parent == draft.revision {
		history := program_history_directory(&p.path)!
		existing_path := os.join_path(history, '${draft.revision}.json')
		if os.is_link(existing_path) { return error('revision history contains a symbolic link') }
		draft.parent = if os.is_file(existing_path) {
			read_program_snapshot(&existing_path)!.parent
		} else {
			''
		}
	}
	draft.validate()!
	return draft
}

fn program_history_directory(path &string) !string {
	dir := os.join_path(*path, 'revisions')
	if os.is_link(dir) || (os.exists(dir) && !os.is_dir(dir)) {
		return error('expected a regular revisions directory')
	}
	return dir
}

fn program_history_path(path &string) !string {
	dir := program_history_directory(path)!
	if !os.exists(dir) { os.mkdir(dir, mode: 0o700)! }
	return dir
}

fn replace_state_text(path &string, name string, text &string) ! {
	final := regular_project_file(path, name)!
	temporary := '${final}.${os.getpid()}-${time.now().unix_nano()}.tmp'
	os.write_file(temporary.clone(), *text)!
	defer { os.rm(temporary) or {} }
	replace_project_file(&temporary, &final)!
}

fn (p &Project) store_snapshot(snapshot &ProgramSnapshot) ! {
	snapshot.validate()!
	if snapshot.binary_sha256 != p.sha256 || snapshot.binary_size != p.size || snapshot.input_identity != p.input_identity {
		return error('snapshot belongs to another binary')
	}
	dir := program_history_path(&p.path)!
	path := regular_project_file(&dir, '${snapshot.revision}.json')!
	if os.exists(path) {
		existing := read_program_snapshot(&path)!
		if existing.revision != snapshot.revision { return error('corrupt saved revision') }
	} else {
		text := json2.encode(snapshot)
		if text.len > program_snapshot_limit {
			return error('encoded program snapshot exceeds 320 MiB')
		}
		replace_state_text(&dir, '${snapshot.revision}.json', &text)!
	}
}

// Immutable revision objects can be shared using ordinary file transport or Git.
pub fn (p &Project) save_snapshot(snapshot &ProgramSnapshot) ! {
	p.store_snapshot(snapshot)!
	replace_state_text(&p.path, '.program-head', &snapshot.revision)!
}

pub fn program_history(path &string) ![]ProgramRevision {
	dir := program_history_directory(path)!
	if !os.exists(dir) { return []ProgramRevision{} }
	mut names := os.ls(dir)!
	if names.len > 10000 { return error('revision history exceeds 10000 entries') }
	names.sort()
	mut revisions := []ProgramRevision{}
	for name in names {
		if !name.ends_with('.json') { continue }
		file := os.join_path(dir, name)
		if os.is_link(file) { return error('revision history contains a symbolic link') }
		snapshot := read_program_snapshot(&file)!
		if name != '${snapshot.revision}.json' {
			return error('revision filename does not match its content')
		}
		revisions << ProgramRevision{ revision: snapshot.revision.clone(), parent: snapshot.parent.clone(), by: snapshot.by.clone(), note: snapshot.note.clone(), created: snapshot.created.clone() }
	}
	return revisions
}

pub fn (snapshot &ProgramSnapshot) materialize(path &string, metadata &string) ! {
	snapshot.validate()!
	if os.exists(*path) { return error('snapshot staging directory already exists') }
	os.mkdir(*path, mode: 0o700)!
	os.write_file(os.join_path(*path, 'project.toml'), *metadata)!
	for file in snapshot.files {
		if file.present { os.write_file(os.join_path(*path, file.name), file.text)! }
	}
}

struct ProgramTransaction {
	directory string
	revision  string
}

// The caller validates the entire candidate analysis and holds lock_edits.
// A journal remains on failure; recover_program rolls back the complete state.
pub fn (p &Project) commit_snapshot(snapshot &ProgramSnapshot, expected &string, abi TargetAbi) ! {
	if !valid_revision(expected) {
		return error('saving program state requires --expect-state REVISION')
	}
	snapshot.validate()!
	if snapshot.binary_sha256 != p.sha256 || snapshot.binary_size != p.size || snapshot.abi != abi.str()
		|| snapshot.input_identity != p.input_identity {
		return error('program snapshot target does not match this binary and ABI')
	}
	snapshot.validate_contents(abi)!
	before := p.snapshot(abi, '', '')!
	if before.revision != *expected {
		return error('program state changed; reload and review the merge again')
	}
	if before.revision == snapshot.revision { return }
	// Persist both history objects before the transaction starts. Any failure
	// after the marker is published remains recoverable, including head updates.
	p.store_snapshot(&before)!
	p.store_snapshot(snapshot)!
	directory := '.program-edit-${os.getpid()}-${time.now().unix_nano()}'
	dir := os.join_path(p.path, directory)
	os.mkdir(dir.clone(), mode: 0o700)!
	mut pending := false
	defer { if !pending { os.rmdir_all(dir) or {} } }
	backup := json2.encode(&before)
	if backup.len > program_snapshot_limit {
		return error('encoded backup snapshot exceeds 320 MiB')
	}
	os.write_file(os.join_path(dir, 'before.json'), backup)!
	os.write_file(os.join_path(dir, '.program-head'), snapshot.revision)!
	for file in snapshot.files {
		if file.present { os.write_file(os.join_path(dir, file.name), file.text)! }
	}
	journal := json2.encode(ProgramTransaction{ directory: directory, revision: before.revision.clone() })
	replace_state_text(&p.path, '.program-transaction.json', &journal)!
	pending = true
	for file in snapshot.files {
		final := regular_project_file(&p.path, file.name)!
		if file.present {
			staged := os.join_path(dir, file.name)
			replace_project_file(&staged, &final)!
		} else if os.exists(final) {
			os.rm(final)!
		}
	}
	staged_head := os.join_path(dir, '.program-head')
	head := regular_project_file(&p.path, '.program-head')!
	replace_project_file(&staged_head, &head)!
	epoch := '${time.now().unix_nano()}'
	replace_state_text(&p.path, '.program-epoch', &epoch)!
	os.rm(os.join_path(p.path, '.program-transaction.json'))!
	pending = false
}

// Call under lock_edits before loading a project with an interrupted transaction.
pub fn recover_program(path &string) !bool {
	journal_path := regular_project_file(path, '.program-transaction.json')!
	if !os.exists(journal_path) { return false }
	text := read_bounded(journal_path.clone(), 4096, false)!
	_ := project_json(&text)!
	journal := json2.decode[ProgramTransaction](text, strict: true)!
	if !journal.directory.starts_with('.program-edit-') || journal.directory.contains('/')
		|| journal.directory.contains('\\') || !valid_revision(&journal.revision) {
		return error('invalid program transaction journal')
	}
	dir := os.join_path(*path, journal.directory)
	if os.is_link(dir) || !os.is_dir(dir) { return error('missing program transaction backup') }
	backup := os.join_path(dir, 'before.json')
	if os.is_link(backup) { return error('invalid program transaction backup') }
	before := read_program_snapshot(&backup)!
	metadata_path := regular_project_file(path, 'project.toml')!
	metadata_text := read_bounded(metadata_path, 1024 * 1024, false)!
	document := toml.parse_text(metadata_text)!
	input_identity := metadata_hash(&document, 'input_identity', 64, true)!
	if before.revision != journal.revision || before.binary_sha256 != document.value('sha256').string()
		|| before.binary_size != document.value('size').u64()
		|| before.input_identity != input_identity {
		return error('program transaction backup does not match this project')
	}
	for file in before.files {
		final := regular_project_file(path, file.name)!
		if file.present {
			replace_state_text(path, file.name, &file.text)!
		} else if os.exists(final) {
			os.rm(final)!
		}
	}
	replace_state_text(path, '.program-head', &before.revision)!
	epoch := '${time.now().unix_nano()}'
	replace_state_text(path, '.program-epoch', &epoch)!
	os.rm(journal_path)!
	os.rmdir_all(dir)!
	return true
}
