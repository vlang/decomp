module main

import json2
import os
import rand
import ui2

const project_types_id = 'project-type-header'

struct ProjectTypesSnapshot {
	has_project bool
	text        string
	revision    string
}

struct ProjectTypesView {
mut:
	current ProjectTypesSnapshot
	draft   string
	loaded  bool
	active  string
	note    string
	error   string
	results chan ProjectTypesResult = chan ProjectTypesResult{cap: 1}
}

fn (state &ProjectTypesView) refreshing_project() bool {
	return state.active in ['init', 'save', 'reload']
}

struct ProjectTypesResult {
	action   string
	snapshot ProjectTypesSnapshot
	error    string
}

fn (mut app Workbench) ensure_project_types() {
	if !app.project_types.loaded || app.project_types.current.has_project != has_workbench_project(app.path) {
		app.run_project_types_action('read')
	}
}

fn (mut app Workbench) run_project_types_action(action string) {
	if app.path == '' || app.project_types.active != '' || (app.annotations.busy && action != 'read')
		|| app.analysis_overrides.refreshing_project() {
		return
	}
	app.project_types.active = action
	app.project_types.error = ''
	app.project_types.note = match action {
		'init' { 'Creating project…' }
		'save' { 'Validating declarations…' }
		else { 'Loading declarations…' }
	}
	spawn project_types_worker(app.cli, app.path, action, app.project_types.current.revision,
		app.project_types.draft, app.project_types.results)
}

fn run_project_types(cli string, binary string, action string, revision string, draft string) !ProjectTypesSnapshot {
	mut args := ['project', 'types', binary, '--json']
	if action == 'init' {
		run_parity_command(cli, ['project', 'init', binary])!
	}
	if action == 'save' {
		dir := os.join_path(os.temp_dir(), 'decomp-types-${rand.uuid_v4()}')
		os.mkdir(dir, mode: 0o700)!
		defer { os.rmdir_all(dir) or {} }
		header := os.join_path(dir, 'types.h')
		os.write_file(header, draft)!
		args << ['--replace-from', header, '--expect-types', revision]
		return json2.decode[ProjectTypesSnapshot](run_parity_command(cli, args)!)
	}
	return json2.decode[ProjectTypesSnapshot](run_parity_command(cli, args)!)
}

fn project_types_worker(cli string, binary string, action string, revision string, draft string, results chan ProjectTypesResult) {
	snapshot := run_project_types(cli, binary, action, revision, draft) or {
		results <- ProjectTypesResult{ action: action, error: err.msg() }
		ui2.request_refresh()
		return
	}
	results <- ProjectTypesResult{ action: action, snapshot: snapshot }
	ui2.request_refresh()
}

fn (mut app Workbench) collect_project_types() {
	mut result := ProjectTypesResult{}
	if app.project_types.results.try_pop(mut result) != .success {
		return
	}
	app.project_types.active = ''
	app.project_types.error = result.error
	app.project_types.note = ''
	if result.error != '' {
		return
	}
	app.project_types.loaded = true
	app.project_types.current = result.snapshot
	app.project_types.draft = result.snapshot.text
	if result.action != 'read' {
		app.project_types.note = match result.action {
			'init' { 'Project created.' }
			'save' { 'Type declarations saved.' }
			else { 'Type declarations reloaded.' }
		}
		mut annotations := app.annotations
		pending_fields := if annotations.target.data {
			data_annotation_changes(annotations.current, annotations.name, annotations.typ, annotations.comment)
		} else {
			annotation_changes(annotations.current, annotations.name, annotations.sig, annotations.comment)
		}
		keep_draft := annotations.loaded && annotations.target == app.annotation_target()
			&& (annotations.parameter.edited || annotations.frame.edited || pending_fields.len > 0)
		app.reload_project()
		if keep_draft {
			annotations.pending = false
			app.annotations = annotations
		}
	}
}

fn (mut app Workbench) handle_project_types_event(event string) bool {
	if event == 'workspace-types' {
		app.page = .types
		app.ensure_project_types()
		return true
	}
	if app.page != .types {
		return false
	}
	match event {
		project_types_id {
			if app.project_types.active == '' && app.project_types.current.has_project {
				app.project_types.draft = ui2.text(project_types_id)
				app.project_types.note = ''
				app.project_types.error = ''
			}
		}
		'project-types-init' {
			if app.project_types.loaded && !app.project_types.current.has_project {
				app.run_project_types_action('init')
			}
		}
		'project-types-save' {
			if app.project_types.active == '' && !app.annotations.busy && app.project_types.current.has_project {
				app.project_types.draft = ui2.text(project_types_id)
				if app.project_types.draft != app.project_types.current.text {
					app.run_project_types_action('save')
				}
			}
		}
		'project-types-reload' { app.run_project_types_action('reload') }
		else { return false }
	}
	return true
}
