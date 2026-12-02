// SPDX-License-Identifier: MIT
module project

import json2
import os
import time
import toml

const transaction_dir = '.platform-transaction'

struct ProjectTransaction {
	format          int = 1
	before          ProjectSnapshot
	after           ProjectSnapshot
	before_revision string
	after_revision  string
}

pub fn ensure_no_transaction(path &string) ! {
	if os.exists(os.join_path(*path, transaction_dir)) {
		return error('project has an unfinished transaction; use decomp platform recover FILE --mode finish|rollback')
	}
}

fn project_generation(path &string) !string {
	return read_bounded(os.join_path(*path, '.project-generation'), 128, true)
}

fn (p &Project) ensure_current_generation() ! {
	ensure_no_transaction(&p.path)!
	if p.generation != project_generation(&p.path)! {
		return error('project snapshot changed; reload it')
	}
}

fn publish_generation(path &string, digest &string) ! {
	final := regular_project_file(path, '.project-generation')!
	tmp := os.join_path(*path, transaction_dir, 'generation.tmp')
	text := *digest + '\n'
	os.write_file(tmp, text)!
	replace_project_file(&tmp, &final)!
}

fn complete_transaction(path &string) ! {
	active := os.join_path(*path, transaction_dir)
	completed := os.join_path(*path, '.platform-completed-${os.getpid()}-${time.now().unix_nano()}')
	// Remove the marker atomically before deleting the recovery journal. A
	// crash during cleanup must not leave an active marker without its journal.
	os.rename(active, completed)!
	os.rmdir_all(completed) or {}
}

fn (s &ProjectSnapshot) files() map[string]string {
	return {
		'annotations.jsonl':   s.annotations.clone()
		'analysis.jsonl':      s.analysis.clone()
		'types.h':             s.types.clone()
		'bookmarks.jsonl':     s.bookmarks.clone()
		'function-tags.jsonl': s.tags.clone()
		'loader.json':         s.loader.clone()
	}
}

fn publish_snapshot(path &string, snapshot &ProjectSnapshot) ! {
	dir := os.join_path(*path, transaction_dir)
	files := snapshot.files()
	mut names := files.keys()
	names.sort()
	for name in names {
		final := regular_project_file(path, name.clone())!
		text := files[name].clone()
		// An absent native loader specification must stay absent: an empty
		// loader.json is not a valid firmware load specification.
		if name == 'loader.json' && text.len == 0 {
			if os.exists(final) { os.rm(final)! }
			continue
		}
		staged := stage_project_file(&dir, name, &text, &final)!
		replace_project_file(&staged, &final)!
	}
}

// The caller holds the common edit lock and has already validated affected
// analysis. A complete before/after journal is published before the first file
// changes. Readers fail closed while it exists; recovery can finish or undo.
pub fn (p &Project) apply_snapshot(next &ProjectSnapshot, expected &string, abi TargetAbi) ! {
	current := p.snapshot()!
	if expected.len == 0 || current.revision() != *expected {
		return error('project changed; preview again and supply the current state revision')
	}
	if next.binary_sha256 != current.binary_sha256 || next.binary_size != current.binary_size
		|| next.loader != current.loader {
		return error('project transaction cannot change binary identity or loader configuration')
	}
	next.validate(abi)!
	if current.revision() == next.revision() { return }
	journal := ProjectTransaction{ before: current.clone(), after: next.clone(), before_revision: current.revision(), after_revision: next.revision() }
	staging := os.join_path(p.path, '.platform-stage-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(staging.clone(), mode: 0o700)!
	defer { os.rmdir_all(staging) or {} }
	os.write_file(os.join_path(staging, 'journal.json'), json2.encode(journal) + '\n')!
	active := os.join_path(p.path, transaction_dir)
	os.rename(staging, active)!
	publish_snapshot(&p.path, next)!
	digest := next.revision()
	publish_generation(&p.path, &digest)!
	// This is the commit point. Until removal, a crash is recoverable and new
	// readers refuse to use a mixture of the old and new project files.
	complete_transaction(&p.path)!
}

pub fn recover_project(path &string, binary_sha256 &string, finish bool) !string {
	mut guard := lock_edits_recovery(path)!
	defer { guard.release() }
	active := os.join_path(*path, transaction_dir)
	if !os.exists(active) { return 'no unfinished transaction' }
	if os.is_link(active) { return error('transaction directory must not be a symlink') }
	text := read_bounded(os.join_path(active, 'journal.json'), 800 * 1024 * 1024, false)!
	validate_json_keys(&text)!
	journal := json2.decode[ProjectTransaction](text)!
	if journal.format != 1 || journal.before_revision != journal.before.revision()
		|| journal.after_revision != journal.after.revision()
		|| journal.before.binary_sha256 != *binary_sha256
		|| journal.after.binary_sha256 != *binary_sha256
		|| journal.before.loader != journal.after.loader {
		return error('corrupted transaction journal or wrong binary')
	}
	metadata := read_bounded(os.join_path(*path, 'project.toml'), 1024 * 1024, false)!
	doc := toml.parse_text(metadata)!
	if doc.value('format').int() != 1 || metadata_hash(&doc, 'sha256', 64, false)! != *binary_sha256
		|| doc.value('size').u64() != journal.before.binary_size
		|| journal.before.binary_size != journal.after.binary_size {
		return error('transaction journal does not belong to this project')
	}
	_ := journal.before.project(path)!
	_ := journal.after.project(path)!
	before_files := journal.before.files()
	after_files := journal.after.files()
	for name, previous in before_files {
		file := regular_project_file(path, name.clone())!
		current := read_bounded(file, annotation_bytes_limit, true)!
		if current != previous && current != after_files[name] {
			return error('${name} changed outside the transaction; preserve and reconcile that edit before recovery')
		}
	}
	if finish {
		publish_snapshot(path, &journal.after)!
	} else {
		publish_snapshot(path, &journal.before)!
	}
	digest := if finish { journal.after_revision.clone() } else { journal.before_revision.clone() }
	publish_generation(path, &digest)!
	complete_transaction(path)!
	return if finish { journal.after_revision.clone() } else { journal.before_revision.clone() }
}
