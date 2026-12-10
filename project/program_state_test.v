// SPDX-License-Identifier: MIT
module project

import json2
import os
import time

fn platform_project_fixture() (string, []u8, Project) {
	path := os.join_path(os.temp_dir(), 'decomp-program-${os.getpid()}-${time.now().unix_nano()}')
	bytes := [u8(0x90), 0xc3]
	binary := 'fixture'
	init(&binary, &path, &bytes) or { panic(err) }
	p := load(&path, &bytes, false) or { panic(err) }
	return path, bytes, p
}

fn platform_snapshot_text(base &ProgramSnapshot, name string, text string) ProgramSnapshot {
	mut files := base.files.clone()
	for i, file in files {
		if file.name == name {
			files[i] = ProgramStateFile{ name: name.clone(), present: true, text: text.clone() }
		}
	}
	return base.with_files(files, 'tester', 'changed state') or { panic(err) }
}

fn test_program_snapshot_stale_write_and_round_trip() {
	path, bytes, p := platform_project_fixture()
	defer { os.rmdir_all(path) or {} }
	base := p.snapshot(.sysv_amd64, 'one', 'base') or { panic(err) }
	changed := platform_snapshot_text(&base, 'annotations.jsonl', '{"func":"0x10","name":"renamed"}\n')
	wrong := '0'.repeat(64)
	if _ := p.commit_snapshot(&changed, &wrong, .sysv_amd64) {
		assert false
	}
	assert os.read_file(os.join_path(path, 'annotations.jsonl'))! == ''
	p.commit_snapshot(&changed, &base.revision, .sysv_amd64) or { panic(err) }
	reloaded := load(&path, &bytes, false) or { panic(err) }
	assert reloaded.facts_for(&Subject{ kind: .func, address: 0x10 }).name == 'renamed'
	assert reloaded.snapshot(.sysv_amd64, '', '')!.revision == changed.revision
	history := program_history(&path) or { panic(err) }
	assert history.len == 2
	if _ := p.commit_snapshot(&base, &base.revision, .sysv_amd64) {
		assert false
	}
}

fn test_program_merge_independent_properties_conflicts_and_deletions() {
	path, _, p := platform_project_fixture()
	defer { os.rmdir_all(path) or {} }
	empty := p.snapshot(.sysv_amd64, '', '') or { panic(err) }
	base := platform_snapshot_text(&empty, 'annotations.jsonl', '{"func":"0x10","name":"original","comment":"base"}\n')
	ours := platform_snapshot_text(&base, 'annotations.jsonl', '{"func":"0x10","name":"local_name","comment":"base"}\n')
	theirs := platform_snapshot_text(&base, 'annotations.jsonl', '{"func":"0x10","name":"original","comment":"incoming comment"}\n')
	resolutions := map[string]string{}
	plan := merge_program_snapshots(&base, &ours, &theirs, &resolutions, '', '') or { panic(err) }
	assert plan.unresolved == 0
	merged_text := plan.snapshot.file_text('annotations.jsonl')
	merged := snapshot_annotations(&merged_text) or { panic(err) }
	assert merged.facts_for(&Subject{ kind: .func, address: 0x10 }).name == 'local_name'
	assert merged.facts_for(&Subject{ kind: .func, address: 0x10 }).comment == 'incoming comment'
	deleted := platform_snapshot_text(&base, 'annotations.jsonl', '{"func":"0x10","comment":"base"}\n')
	conflict := merge_program_snapshots(&base, &ours, &deleted, &resolutions, '', '') or { panic(err) }
	assert conflict.unresolved == 1
	assert conflict.conflicts[0].key == 'annotation:func:0x10:name'
	choices := {
		'annotation:func:0x10:name': 'theirs'
	}
	resolved := merge_program_snapshots(&base, &ours, &deleted, &choices, '', '') or { panic(err) }
	assert resolved.unresolved == 0
	text := resolved.snapshot.file_text('annotations.jsonl')
	assert snapshot_annotations(&text)!.facts_for(&Subject{ kind: .func, address: 0x10 }).name == ''
	stale_choice := {
		'annotation:func:0x20:name': 'ours'
	}
	if _ := merge_program_snapshots(&base, &ours, &deleted, &stale_choice, '', '') {
		assert false
	}
}

fn test_program_recovery_blocks_readers_and_restores_all_files() {
	path, bytes, p := platform_project_fixture()
	defer { os.rmdir_all(path) or {} }
	base := p.snapshot(.sysv_amd64, '', '') or { panic(err) }
	directory := '.program-edit-interrupted'
	dir := os.join_path(path, directory)
	os.mkdir(dir)!
	os.write_file(os.join_path(dir, 'before.json'), json2.encode(&base))!
	journal := json2.encode(ProgramTransaction{ directory: directory, revision: base.revision.clone() })
	os.write_file(os.join_path(path, '.program-transaction.json'), journal)!
	os.write_file(os.join_path(path, 'annotations.jsonl'), '{"func":"0x10","name":"partial"}\n')!
	os.write_file(os.join_path(path, 'types.h'), 'typedef int Broken;\n')!
	os.write_file(os.join_path(path, 'analysis.jsonl'), '{"kind":"data","address":"0x1","end":"0x2"}\n')!
	if _ := load(&path, &bytes, false) {
		assert false
	}
	assert recover_program(&path)!
	assert !recover_program(&path)!
	reloaded := load(&path, &bytes, false) or { panic(err) }
	assert reloaded.snapshot(.sysv_amd64, '', '')!.revision == base.revision
	assert !os.exists(os.join_path(path, 'analysis.jsonl'))
}

fn test_program_snapshot_rejects_tampering_and_foreign_binary() {
	path, _, p := platform_project_fixture()
	defer { os.rmdir_all(path) or {} }
	base := p.snapshot(.sysv_amd64, '', '') or { panic(err) }
	mut tampered := base.clone()
	tampered.revision = 'f'.repeat(64)
	if _ := tampered.validate() {
		assert false
	}
	mut foreign := ProgramSnapshot{ binary_sha256: 'a'.repeat(64), binary_size: base.binary_size, abi: base.abi.clone(), files: base.files.clone() }
	foreign.revision = foreign.content_revision()
	if _ := p.commit_snapshot(&foreign, &base.revision, .sysv_amd64) {
		assert false
	}
}

fn test_shared_type_archive_checks_abi_revision_and_conflicting_layouts() {
	header := 'struct Shared { int value; };'
	archive := type_archive('common', &header, .sysv_amd64, 'analyst', '') or { panic(err) }
	empty := ''
	assert archive.merge_into(&empty, .sysv_amd64)!.contains('struct Shared')
	if _ := archive.merge_into(&empty, .win64) {
		assert false
	}
	conflict := 'struct Shared { long value; };'
	if _ := archive.merge_into(&conflict, .sysv_amd64) {
		assert false
	}
	mut corrupt := archive.clone()
	corrupt.revision = '0'.repeat(64)
	if _ := corrupt.merge_into(&empty, .sysv_amd64) {
		assert false
	}
}

fn test_match_correction_persists_rejection_and_requires_current_revision() {
	path, _, p := platform_project_fixture()
	defer { os.rmdir_all(path) or {} }
	base := p.snapshot(.sysv_amd64, '', '') or { panic(err) }
	first := MatchDecision{ before_sha256: 'a'.repeat(64), after_sha256: p.sha256.clone(), before: '0x10', after: '0x20', action: 'accept' }
	p.set_match_decision(&first, &base.revision, .sysv_amd64) or { panic(err) }
	second := MatchDecision{ before_sha256: first.before_sha256.clone(), after_sha256: first.after_sha256.clone(), before: first.before.clone(), after: '0x30', action: 'accept' }
	if _ := p.set_match_decision(&second, &base.revision, .sysv_amd64) {
		assert false
	}
	current := p.snapshot(.sysv_amd64, '', '') or { panic(err) }
	p.set_match_decision(&second, &current.revision, .sysv_amd64) or { panic(err) }
	decisions := p.match_decisions() or { panic(err) }
	assert decisions.len == 2
	assert decisions[0].after == '0x20' && decisions[0].action == 'reject'
	assert decisions[1].after == '0x30' && decisions[1].action == 'accept'
}

fn test_project_input_interpretation_binding_preserves_legacy_native_only() {
	path, bytes, legacy := platform_project_fixture()
	defer { os.rmdir_all(path) or {} }
	identity := 'a'.repeat(64)
	other := 'b'.repeat(64)
	legacy.validate_input_identity(&identity, false) or { panic(err) }
	if _ := legacy.validate_input_identity(&identity, true) {
		assert false
	}
	bound_path := path + '-bound'
	defer { os.rmdir_all(bound_path) or {} }
	binary := 'fixture'
	init_with_input_identity(&binary, &bound_path, &bytes, &identity) or { panic(err) }
	bound := load(&bound_path, &bytes, false) or { panic(err) }
	assert bound.input_identity == identity
	bound.validate_input_identity(&identity, true) or { panic(err) }
	if _ := bound.validate_input_identity(&other, false) {
		assert false
	}
	base := legacy.snapshot(.sysv_amd64, '', '') or { panic(err) }
	incoming := bound.snapshot(.sysv_amd64, '', '') or { panic(err) }
	assert incoming.revision != base.revision
	choices := map[string]string{}
	if _ := merge_program_snapshots(&base, &base, &incoming, &choices, '', '') {
		assert false
	}
}

fn test_program_history_and_snapshot_exports_reject_symlinks() {
	$if !windows {
		path, _, p := platform_project_fixture()
		defer { os.rmdir_all(path) or {} }
		snapshot := p.snapshot(.sysv_amd64, '', '') or { panic(err) }
		dir := program_history_path(&path) or { panic(err) }
		target := os.join_path(path, 'unrelated.txt')
		os.write_file(target.clone(), 'leave this file intact')!
		link := os.join_path(dir, '${snapshot.revision}.json')
		os.symlink(target.clone(), link.clone())!
		if _ := p.save_snapshot(&snapshot) {
			assert false
		}
		assert os.read_file(target)! == 'leave this file intact'
		os.rm(link.clone())!
		p.save_snapshot(&snapshot)!
		os.rmdir_all(dir.clone())!
		shared := os.join_path(path, 'shared-history')
		os.mkdir(shared.clone())!
		shared_snapshot := os.join_path(shared, '${snapshot.revision}.json')
		snapshot.write(&shared_snapshot)!
		os.symlink(shared.clone(), dir.clone())!
		if _ := program_history(&path) {
			assert false
		}
		if _ := p.snapshot(.sysv_amd64, '', '') {
			assert false
		}
		os.rm(dir.clone())!
		missing := os.join_path(path, 'must-not-be-created')
		os.symlink(missing.clone(), dir.clone())!
		if _ := program_history(&path) {
			assert false
		}
		out := os.join_path(path, 'snapshot-export.json')
		os.symlink(missing.clone(), out.clone())!
		if _ := snapshot.write(&out) {
			assert false
		}
		assert !os.exists(missing)
	}
}
