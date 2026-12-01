module main

import json2

fn test_analysis_validation_keeps_saved_revision_and_pending_draft() {
	draft := '{"kind":"noreturn","address":"0x401000","noreturn":true}'
	mut state := AnalysisOverridesView{
		current: AnalysisOverridesSnapshot{ has_project: true, revision: 'saved', text: 'original log' }
		loaded:  true
		draft:   draft
		active:  'validate'
	}
	proposed := AnalysisOverridesSnapshot{ has_project: true, revision: 'proposed', text: 'proposed log', dry_run: true }
	assert !state.receive(AnalysisOverridesResult{ action: 'validate', snapshot: proposed })
	assert state.current.revision == 'saved'
	assert state.current.text == 'original log'
	assert state.draft == draft && state.has_preview
	assert state.preview.revision == 'proposed'
	args := analysis_overrides_args('/tmp/binary with spaces', 'apply', '/tmp/records.json', state.current.revision)
	assert args[args.index('--expect-analysis') + 1] == 'saved'
	assert '--dry-run' !in args
	state.edit(draft + ' ')
	assert !state.has_preview
}

fn test_analysis_refresh_and_stale_write_errors_preserve_drafts() {
	mut state := AnalysisOverridesView{
		current: AnalysisOverridesSnapshot{ has_project: true, revision: 'before' }
		loaded:  true
		draft:   '{unfinished'
		active:  'apply'
	}
	assert !state.receive(AnalysisOverridesResult{ action: 'apply', error: 'analysis.jsonl changed on disk' })
	assert state.current.revision == 'before' && state.draft == '{unfinished'
	assert state.error.contains('changed on disk') && state.active == ''
	assert state.receive(AnalysisOverridesResult{
		action:   'refresh'
		snapshot: AnalysisOverridesSnapshot{ has_project: true, revision: 'after' }
	})
	assert state.current.revision == 'after' && state.draft == '{unfinished'
	assert state.note.contains('draft is kept')
	assert !state.receive(AnalysisOverridesResult{
		action:   'refresh'
		snapshot: AnalysisOverridesSnapshot{ has_project: true, revision: 'after' }
	})
}

fn test_analysis_apply_clears_only_the_committed_batch() {
	mut state := AnalysisOverridesView{
		current:     AnalysisOverridesSnapshot{ has_project: true, revision: 'before' }
		loaded:      true
		draft:       '[{"kind":"function","address":"0x401000"}]'
		has_preview: true
		address:     '0x401000'
		end:         '0x401020'
		active:      'apply'
	}
	assert state.receive(AnalysisOverridesResult{
		action:   'apply'
		snapshot: AnalysisOverridesSnapshot{ has_project: true, revision: 'after', written: 1 }
	})
	assert state.current.revision == 'after'
	assert state.draft == '' && !state.has_preview
	assert state.address == '0x401000' && state.end == '0x401020'
	assert state.note.contains('1 override records applied')
}

fn test_analysis_templates_seed_unknown_entries_and_preserve_existing_batches() {
	seed := analysis_override_example('function', '0x401234', '', 'x86_64', 'elf') or { panic(err) }
	first := json2.decode[map[string]json2.Any](seed) or { panic(err) }
	assert first['address'] or { json2.Null{} } == json2.Any('0x401234')
	assert 'end' !in first
	range := analysis_override_example('function', '0x401234', '0x401240', 'x86_64', 'elf') or { panic(err) }
	second := json2.decode[map[string]json2.Any](range) or { panic(err) }
	assert second['end'] or { json2.Null{} } == json2.Any('0x401240')
	if _ := analysis_override_example('function', '0x401234', '0x401200', 'x86_64', 'elf') {
		assert false, 'Backwards function range accepted'
	}
	if _ := analysis_override_example('function', '-1', '', 'x86_64', 'elf') {
		assert false, 'Negative address accepted'
	}
	batch := append_analysis_example(seed, range) or { panic(err) }
	assert (json2.decode[[]json2.Any](batch) or { panic(err) }).len == 2
	if _ := append_analysis_example('{unfinished', seed) {
		assert false, 'Invalid draft was silently replaced'
	}
	if _ := append_analysis_example('true', seed) {
		assert false, 'Non-record draft was silently replaced'
	}
}

fn test_analysis_signature_examples_use_the_images_register_convention() {
	for pair in [['x86_64', 'elf', 'sysv', 'rdi', 'rax'], ['x86_64', 'pe', 'win64', 'rcx', 'rax'],
		['aarch64', 'elf', 'aapcs64', 'x0', 'x0'], ['aarch64', 'macho', 'darwin_arm64', 'x0', 'x0'],
		['aarch64', 'pe', 'windows_arm64', 'x0', 'x0']] {
		text := analysis_override_example('signature', '0x1000', '', pair[0], pair[1]) or { panic(err) }
		record := json2.decode[map[string]json2.Any](text) or { panic(err) }
		assert record['abi'] or { json2.Null{} } == json2.Any(pair[2])
		params := record['params'] or { panic('missing params') }
		parameter := params.as_array()[0].as_map()
		assert parameter['register'] or { json2.Null{} } == json2.Any(pair[3])
		result := record['result'] or { panic('missing result') }
		assert result.as_map()['register'] or { json2.Null{} } == json2.Any(pair[4])
	}
}

fn test_analysis_snapshot_displays_effective_records_and_provenance() {
	snapshot := json2.decode[AnalysisOverridesSnapshot]('{
		"has_project": true,
		"revision": "saved",
		"records": [{"kind":"noreturn","address":"0x401000","noreturn":true,"by":"Reviewer","note":"Confirmed exit"}],
		"text": "audit log",
		"provenance": [{"kind":"noreturn","address":"0x401000","line":7,"by":"Reviewer","note":"Confirmed exit"}]
	}') or { panic(err) }
	summary := analysis_overrides_summary(&snapshot)
	assert summary.contains('0x401000') && summary.contains('noreturn')
	assert summary.contains('analysis.jsonl:7 noreturn at 0x401000 by Reviewer: Confirmed exit')
	assert !summary.contains('audit log')
	validate := analysis_overrides_args('binary with spaces', 'validate', 'draft with spaces', 'original')
	assert validate[1] == 'binary with spaces'
	assert validate[validate.index('--from') + 1] == 'draft with spaces'
	assert validate[validate.index('--expect-analysis') + 1] == 'original'
	assert '--dry-run' in validate
}
