// SPDX-License-Identifier: MIT
module project

import os
import os.filelock
import time
import crypto.sha256

const annotation_bytes_limit = 256 * 1024 * 1024
const type_header_limit = 4 * 1024 * 1024

// The lock inode stays in the project, including when annotations are replaced
// or compacted. Writers acquire it before loading their destination snapshot.
pub fn lock_edits(path &string, preview bool) !filelock.FileLock {
	ensure_no_transaction(path)!
	return acquire_project_lock(path, preview, false)
}

fn lock_edits_recovery(path &string) !filelock.FileLock {
	return acquire_project_lock(path, false, true)
}

fn acquire_project_lock(path &string, preview bool, recovery bool) !filelock.FileLock {
	lock_path := os.join_path(*path, '.edit.lock')
	mut guard := filelock.new_file(lock_path.clone())
	if preview { return guard }
	if !os.is_file(os.join_path(*path, 'project.toml')) { return error('no project at ${*path}') }
	if !os.exists(lock_path) {
		mut file := os.open_append(lock_path)!
		file.close()
	}
	if !guard.wait_acquire(10 * time.second) {
		return error('project edit lock is unavailable: ${*path}')
	}
	if !recovery {
		ensure_no_transaction(path) or {
			guard.release()
			return err
		}
	}
	return guard
}

fn regular_project_file(project_path &string, name string) !string {
	path := os.join_path(*project_path, name)
	if os.is_link(path) || (os.exists(path) && !os.is_file(path)) {
		return error('expected a regular project file: ${path}')
	}
	return path
}

fn stage_project_file(dir &string, name string, text &string, original &string) !string {
	path := os.join_path(*dir, name)
	os.write_file(path.clone(), *text)!
	if os.file_size(path) != u64(text.len) { return error('incomplete write to ${path}') }
	$if !windows {
		if stat := os.stat(*original) { os.chmod(path.clone(), int(stat.mode & 0o777))! }
	}
	return path
}

pub fn (p &Project) type_header_revision() string {
	return sha256.sum(p.types.bytes()).hex()
}

pub fn read_type_header_file(path &string) !string {
	if !os.is_file(*path) { return error('expected a C header file: ${*path}') }
	return read_bounded(*path, type_header_limit, false)
}

// The caller loads the project under lock. The expected revision is the
// header the editor started from, so edits made elsewhere cannot be lost.
pub fn (mut p Project) replace_type_header(text &string, expected &string, abi TargetAbi) ! {
	if expected.len > 0 && *expected != p.type_header_revision() {
		return error('types.h changed on disk. Reload declarations before saving.')
	}
	if text.len > type_header_limit { return error('types.h exceeds 4 MiB') }
	previous := p.types.clone()
	p.types = text.clone()
	mut committed := false
	defer { if !committed { p.types = previous.clone() } }
	p.validate_for_target(abi)!
	header := regular_project_file(&p.path, 'types.h')!
	dir := os.join_path(p.path, '.type-header-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(dir.clone(), mode: 0o700)!
	defer { os.rmdir_all(dir) or {} }
	staged := stage_project_file(&dir, 'types.h', text, &header)!
	replace_project_file(&staged, &header)!
	committed = true
}

// The caller holds the edit lock and loaded this snapshot under that lock.
// Stage both files before publishing. The header alone must remain valid with
// the original log, so an interrupted apply can be safely retried.
pub fn (mut p Project) append_transferred(records &[]Annotation, types &string, abi TargetAbi) ! {
	if records.len == 0 && types.len == 0 { return }
	if types.len > type_header_limit { return error('types.h exceeds 4 MiB') }
	old_types := p.types.clone()
	if types.len > 0 {
		p.types = types.clone()
		p.validate_for_target(abi)!
	}
	mut lines := []string{cap: records.len}
	for record in *records {
		line := encode_record(&record)
		parsed := parse_record(&line)!
		p.apply(parsed)
		lines << line
	}
	p.validate_for_target(abi)!
	dir := os.join_path(p.path, '.annotations-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(dir.clone(), mode: 0o700)!
	defer { os.rmdir_all(dir) or {} }
	mut log := ''
	mut staged_log := ''
	if records.len > 0 {
		log = regular_project_file(&p.path, 'annotations.jsonl')!
		previous := read_bounded(log.clone(), annotation_bytes_limit, true)!
		separator := if previous.len == 0 || previous.ends_with('\n') { '' } else { '\n' }
		addition := separator + lines.join('\n') + '\n'
		if previous.len + addition.len > annotation_bytes_limit {
			return error('annotation log would exceed 256 MiB')
		}
		combined := previous + addition
		staged_log = stage_project_file(&dir, 'annotations.jsonl', &combined, &log)!
	}
	if types.len == 0 {
		replace_project_file(&staged_log, &log)!
		return
	}
	header := regular_project_file(&p.path, 'types.h')!
	staged_header := stage_project_file(&dir, 'types.h', types, &header)!
	backup := if records.len > 0 && os.exists(header) {
		stage_project_file(&dir, 'previous-types.h', &old_types, &header)!
	} else {
		''
	}
	replace_project_file(&staged_header, &header)!
	if records.len == 0 { return }
	replace_project_file(&staged_log, &log) or {
		failure := err.msg()
		if backup.len > 0 {
			replace_project_file(&backup, &header) or { return error('${failure}. Restoring types.h failed: ${err.msg()}') }
		} else {
			os.rm(header) or { return error('${failure}. Restoring types.h failed: ${err.msg()}') }
		}
		return error(failure)
	}
}
