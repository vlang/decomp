module main

import ui2

fn test_analysis_overrides_navigation_is_available_without_discovered_functions() {
	mut app := Workbench{ path: '/missing/binary', format: 'elf' }
	app.analysis_overrides.loaded = true
	view := app.annotation_contents(ui2.rect(0, 0, 600, 400))
	assert view.children.any(it.id == 'workspace-analysis-overrides' && it.enabled)
	assert app.handle_analysis_overrides_event('workspace-analysis-overrides')
	assert app.page == .analysis_overrides && app.analysis_overrides.active == ''
	app.analysis_overrides.current = AnalysisOverridesSnapshot{ has_project: true, revision: 'saved' }
	app.analysis_overrides.address = '0x401234'
	assert app.handle_analysis_overrides_event('analysis-overrides-example:function')
	assert app.analysis_overrides.draft.contains('0x401234')
	assert app.handle_analysis_overrides_event('analysis-overrides-example:signature')
	assert app.analysis_overrides.note.contains('editable signature example with one scalar parameter')
	examples := app.analysis_overrides_contents(ui2.rect(0, 0, 1000, 900))
	assert examples.children.any(it.id == 'analysis-overrides-example:signature' && it.text == 'Signature Example')
	assert app.handle_annotation_event('workspace-annotations')
	assert app.page == .annotations
	assert app.analysis_overrides.draft.contains('0x401234')
}

fn test_analysis_editor_busy_guards_and_layout_preserve_a_failed_draft() {
	mut app := Workbench{ path: '/missing/binary', format: 'elf', page: .analysis_overrides }
	app.analysis_overrides.loaded = true
	app.analysis_overrides.current = AnalysisOverridesSnapshot{ has_project: true, revision: 'saved' }
	app.analysis_overrides.draft = '{unfinished'
	app.analysis_overrides.error = 'Invalid JSON'
	for width in [284.0, 650.0, 1000.0] {
		panel := app.analysis_overrides_contents(ui2.rect(0, 0, width, 900))
		assert panel.children.any(it.id == analysis_overrides_draft_id && it.text == '{unfinished' && it.enabled)
		assert panel.children.any(it.id == 'analysis-overrides-validate' && it.enabled)
		assert panel.children.any(it.id == 'analysis-overrides-apply' && it.enabled)
		for child in panel.children {
			assert child.frame.x >= 0 && child.frame.y >= 0
			assert child.frame.x + child.frame.width <= width + 0.1, '${child.id}: horizontal overflow'
			assert child.frame.y + child.frame.height <= 900.1, '${child.id}: vertical overflow'
		}
	}
	app.analysis_overrides.active = 'validate'
	assert !app.analysis_overrides_available()
	view := app.analysis_overrides_contents(ui2.rect(0, 0, 1000, 900))
	assert view.children.any(it.id == analysis_overrides_draft_id && !it.enabled)
	assert view.children.any(it.id == 'analysis-overrides-apply' && !it.enabled)
	app.analysis_overrides.active = ''
	app.project_types.active = 'save'
	assert !app.analysis_overrides_available()
	app.project_types.active = ''
	app.annotations.busy = true
	assert !app.analysis_overrides_available()
}

fn test_analysis_apply_disables_annotation_writes_until_analysis_reloads() {
	mut app := Workbench{ page: .annotations, selected: 0, functions: [Function{ address: '0x401000' }] }
	app.receive_annotations(Update{
		annotation_target: app.annotation_target()
		annotations:       ServiceAnnotationFields{ has_project: true }
	})
	assert app.annotation_ready()
	app.analysis_overrides.active = 'apply'
	assert !app.annotation_ready()
	app.run_project_types_action('save')
	assert app.project_types.active == ''
	app.analysis_overrides.active = ''
	assert app.annotation_ready()
}
