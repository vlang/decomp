// SPDX-License-Identifier: MIT
// vtest vflags: -ownership
module project

import crypto.sha256
import json2
import os

fn platform_snapshot(annotations string) ProjectSnapshot {
	return ProjectSnapshot{ binary_sha256: sha256.sum([u8(1), 2, 3]).hex(), binary_size: 3, annotations: annotations }
}

fn platform_revision_json(p &Project) !string {
	snapshot := p.snapshot()!
	revision := snapshot.revision()
	return json2.encode({
		'revision': revision
	})
}

fn test_project_revision_serialization_repeats_without_moving_snapshot_fields() {
	root := os.join_path(os.vtmp_dir(), 'decomp_revision_json_${os.getpid()}')
	defer { os.rmdir_all(root) or {} }
	binary := 'fixture'
	bytes := [u8(1), 2, 3]
	init(&binary, &root, &bytes)!
	append(&root, &Annotation{ func: '0x1000', name: 'reviewed', comment: 'owned text' })!
	for _ in 0 .. 20 {
		p := load(&root, &bytes, false)!
		snapshot := p.snapshot()!
		expected := snapshot.revision()
		encoded := platform_revision_json(&p)!
		decoded := json2.decode[map[string]string](encoded)!
		assert decoded['revision'] == expected
		assert snapshot.revision() == expected
		assert p.facts_for(&Subject{ kind: .func, address: 0x1000 }).name == 'reviewed'
	}
}

fn test_project_merge_combines_independent_properties_and_preserves_provenance() {
	base := platform_snapshot('{"func":"0x1000","name":"old","comment":"base","by":"first"}\n')
	local := platform_snapshot(base.annotations + '{"func":"0x1000","name":"renamed","by":"alice"}\n')
	incoming := platform_snapshot(base.annotations + '{"func":"0x1000","comment":"reviewed","by":"bob"}\n')
	plan := merge_project_snapshots(&base, &local, &incoming, &map[string]string{}, .sysv_amd64)!
	assert plan.unresolved == 0
	assert plan.changed == ['annotation/func:0x1000/comment']
	empty := ''
	merged := plan.result.project(&empty)!
	facts := merged.facts_for(&Subject{ kind: .func, address: 0x1000 })
	assert facts.name == 'renamed' && facts.name_source.by == 'alice'
	assert facts.comment == 'reviewed' && facts.comment_source.by == 'bob'
}

fn test_project_merge_requires_explicit_choice_for_delete_modify_and_rejects_stale_choices() {
	base := platform_snapshot('{"func":"0x1000","comment":"base"}\n')
	local := platform_snapshot(base.annotations + '{"func":"0x1000","comment":"","delete":true}\n')
	incoming := platform_snapshot('{"func":"0x1000","comment":"changed"}\n')
	preview := merge_project_snapshots(&base, &local, &incoming, &map[string]string{}, .sysv_amd64)!
	assert preview.unresolved == 1 && preview.conflicts.len == 1
	assert preview.conflicts[0].key == 'annotation/func:0x1000/comment'
	choices := {
		'annotation/func:0x1000/comment': 'incoming'
	}
	resolved := merge_project_snapshots(&base, &local, &incoming, &choices, .sysv_amd64)!
	assert resolved.unresolved == 0 && resolved.result.annotations.contains('changed')
	if _ := merge_project_snapshots(&base, &incoming, &incoming, &choices, .sysv_amd64) {
		assert false, 'stale resolution must not be silently ignored'
	}
	wrong := ProjectSnapshot{ binary_sha256: sha256.sum([u8(4)]).hex(), binary_size: 1 }
	if _ := merge_project_snapshots(&base, &local, &wrong, &map[string]string{}, .sysv_amd64) {
		assert false
	}
}

fn test_project_merge_keeps_independent_analysis_bookmarks_and_tags() {
	base := platform_snapshot('')
	local := ProjectSnapshot{
		binary_sha256: base.binary_sha256.clone()
		binary_size:   base.binary_size
		analysis:      '{"kind":"noreturn","address":"0x1000","noreturn":true,"by":"alice"}\n'
		bookmarks:     '{"address":"0x1000","type":"review","category":"flow","comment":"local"}\n'
	}
	incoming := ProjectSnapshot{
		binary_sha256: base.binary_sha256.clone()
		binary_size:   base.binary_size
		analysis:      '{"kind":"noreturn","address":"0x2000","noreturn":false,"by":"bob"}\n'
		tags:          '{"name":"reviewed","comment":"incoming","functions":["0x2000"]}\n'
	}
	plan := merge_project_snapshots(&base, &local, &incoming, &map[string]string{}, .sysv_amd64)!
	assert plan.unresolved == 0
	empty := ''
	result := plan.result.project(&empty)!
	assert result.effective_analysis().len == 2
	assert plan.result.analysis.contains('alice') && plan.result.analysis.contains('bob')
	assert plan.result.bookmarks.contains('local') && plan.result.tags.contains('reviewed')
}

fn test_project_transaction_rejects_stale_revision_and_publishes_complete_snapshot() {
	root := os.join_path(os.vtmp_dir(), 'decomp_transaction_${os.getpid()}')
	defer { os.rmdir_all(root) or {} }
	binary := 'fixture'
	bytes := [u8(1), 2, 3]
	init(&binary, &root, &bytes)!
	p := load(&root, &bytes, false)!
	before := p.snapshot()!
	after := ProjectSnapshot{ binary_sha256: before.binary_sha256.clone(), binary_size: before.binary_size, annotations: '{"func":"0x1000","name":"saved"}\n', types: 'typedef unsigned long Count;\n' }
	wrong := 'stale'
	if _ := p.apply_snapshot(&after, &wrong, .sysv_amd64) {
		assert false
	}
	assert os.read_file(os.join_path(root, 'annotations.jsonl'))! == ''
	revision := before.revision()
	p.apply_snapshot(&after, &revision, .sysv_amd64)!
	next := load(&root, &bytes, false)!
	assert next.snapshot()!.revision() == after.revision()
	assert next.facts_for(&Subject{ kind: .func, address: 0x1000 }).name == 'saved'
	assert !os.exists(os.join_path(root, transaction_dir))
	if _ := p.snapshot() {
		assert false, 'stale in-memory project should be rejected'
	}
}

fn test_project_transaction_recovery_is_fail_closed_and_detects_external_edits() {
	root := os.join_path(os.vtmp_dir(), 'decomp_recovery_${os.getpid()}')
	defer { os.rmdir_all(root) or {} }
	binary := 'fixture'
	bytes := [u8(1), 2, 3]
	init(&binary, &root, &bytes)!
	p := load(&root, &bytes, false)!
	before := p.snapshot()!
	after := ProjectSnapshot{ binary_sha256: before.binary_sha256.clone(), binary_size: before.binary_size, annotations: '{"func":"0x1000","name":"saved"}\n', types: 'typedef unsigned long Count;\n' }
	journal := ProjectTransaction{ before: before.clone(), after: after.clone(), before_revision: before.revision(), after_revision: after.revision() }
	dir := os.join_path(root, transaction_dir)
	os.mkdir(dir.clone())!
	os.write_file(os.join_path(dir, 'journal.json'), json2.encode(journal))!
	// Simulate termination after one destination file was replaced.
	os.write_file(os.join_path(root, 'annotations.jsonl'), after.annotations.clone())!
	if _ := load(&root, &bytes, false) {
		assert false
	}
	if mut guard := lock_edits(&root, false) {
		guard.release()
		assert false
	}
	os.write_file(os.join_path(root, 'types.h'), '// an independent edit\n')!
	if _ := recover_project(&root, &before.binary_sha256, true) {
		assert false
	}
	assert os.exists(dir)
	os.write_file(os.join_path(root, 'types.h'), before.types.clone())!
	assert recover_project(&root, &before.binary_sha256, false)! == before.revision()
	restored := load(&root, &bytes, false)!
	assert restored.snapshot()!.revision() == before.revision()
	// Recreate an interrupted transaction at a different publication point and
	// exercise the forward/idempotent recovery path as well.
	os.mkdir(dir.clone())!
	second_journal := ProjectTransaction{ before: before.clone(), after: after.clone(), before_revision: before.revision(), after_revision: after.revision() }
	os.write_file(os.join_path(dir, 'journal.json'), json2.encode(second_journal))!
	os.write_file(os.join_path(root, 'types.h'), after.types.clone())!
	assert recover_project(&root, &before.binary_sha256, true)! == after.revision()
	finished := load(&root, &bytes, false)!
	assert finished.snapshot()!.revision() == after.revision()
	assert recover_project(&root, &before.binary_sha256, true)! == 'no unfinished transaction'
}

fn test_project_history_round_trip_and_tampered_revision_are_checked() {
	root := os.join_path(os.vtmp_dir(), 'decomp_history_${os.getpid()}')
	defer { os.rmdir_all(root) or {} }
	binary := 'fixture'
	bytes := [u8(1), 2, 3]
	init(&binary, &root, &bytes)!
	p := load(&root, &bytes, false)!
	by := 'alice'
	note := 'baseline'
	empty := ''
	revision := p.checkpoint(&by, &note, &empty, .sysv_amd64)!
	exported := os.join_path(root, 'export.json')
	revision.export(&exported)!
	reloaded := read_project_revision(&exported)!
	assert reloaded.id == revision.id
	history := project_history(&root, 10)!
	assert history.len == 1 && history[0].by == 'alice'
	text := os.read_file(exported.clone())!
	os.write_file(exported.clone(), text.replace('baseline', 'tampered'))!
	if _ := read_project_revision(&exported) {
		assert false
	}
}

fn test_shared_type_archives_preserve_destination_and_reject_abi_or_layout_changes() {
	root := os.join_path(os.vtmp_dir(), 'decomp_archive_${os.getpid()}')
	os.mkdir_all(root.clone())!
	defer { os.rmdir_all(root) or {} }
	p := Project{ types: 'struct Node { int value; struct Node *next; };' }
	name := 'nodes'
	by := 'alice'
	archive := p.type_archive(&name, &by, .sysv_amd64)!
	path := os.join_path(root, 'nodes.json')
	archive.write(&path)!
	read := read_type_archive(&path, .sysv_amd64)!
	destination := Project{ types: 'typedef int Existing;\n' }
	merged := destination.import_type_archive(&read, .sysv_amd64)!
	assert merged.contains('Existing') && merged.contains('struct Node')
	if _ := read_type_archive(&path, .win64) {
		assert false
	}
	conflict := Project{ types: 'struct Node { double value; };' }
	if _ := conflict.import_type_archive(&read, .sysv_amd64) {
		assert false
	}
}

fn test_match_corrections_preserve_one_to_one_decisions_and_require_expected_revision() {
	root := os.join_path(os.vtmp_dir(), 'decomp_matches_${os.getpid()}')
	os.mkdir_all(root.clone())!
	defer { os.rmdir_all(root) or {} }
	path := os.join_path(root, 'matches.json')
	mut decisions := MatchDecisions{ before_sha256: sha256.sum([u8(1)]).hex(), after_sha256: sha256.sum([u8(2)]).hex(), architecture: 'x86_64', abi: 'sysv_amd64' }
	decisions.decide(&MatchDecision{ before: '0x10', after: '0x20', decision: 'accept', by: 'alice' })!
	decisions.decide(&MatchDecision{ before: '0x10', after: '0x30', decision: 'accept', by: 'bob' })!
	assert decisions.entries.len == 1 && decisions.entries[0].after == '0x30'
	empty := ''
	decisions.write(&path, &empty)!
	previous := read_match_decisions(&path)!
	expected := previous.revision()
	decisions.decide(&MatchDecision{ before: '0x10', after: '0x30', decision: 'reject' })!
	if _ := decisions.write(&path, &empty) {
		assert false
	}
	decisions.write(&path, &expected)!
	if _ := previous.write(&path, &expected) {
		assert false
	}
}
