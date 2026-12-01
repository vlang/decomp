module main

import json2
import os
import rand
import ui2

const analysis_overrides_draft_id = 'analysis-overrides-draft'
const analysis_overrides_address_id = 'analysis-overrides-address'
const analysis_overrides_end_id = 'analysis-overrides-end'
// The snapshot includes escaped log text, effective records, and provenance.
// Its response can exceed the ordinary display budget for a valid 16 MiB log.
const analysis_overrides_output_limit = 256 * 1024 * 1024

fn (mut app Workbench) ensure_analysis_overrides() {
	if !app.analysis_overrides.loaded
		|| app.analysis_overrides.current.has_project != has_workbench_project(app.path) {
		app.run_analysis_overrides_action('read')
	}
}

fn (app &Workbench) analysis_overrides_available() bool {
	return app.path != '' && app.analysis_overrides.active == '' && !app.annotations.busy
		&& !app.project_types.refreshing_project()
}

fn (mut app Workbench) run_analysis_overrides_action(action string) {
	if !app.analysis_overrides_available() { return }
	if action in ['apply', 'validate'] {
		if !app.analysis_overrides.current.has_project || app.analysis_overrides.draft.trim_space() == '' {
			return
		}
		if app.analysis_overrides.current.revision == '' {
			app.analysis_overrides.error = 'Refresh the saved overrides before applying this draft.'
			return
		}
	}
	app.analysis_overrides.active = action
	app.analysis_overrides.error = ''
	app.analysis_overrides.note = match action {
		'init' { 'Creating project…' }
		'validate' { 'Validating proposed analysis…' }
		'apply' { 'Validating and applying overrides…' }
		else { 'Loading saved overrides…' }
	}
	spawn analysis_overrides_worker(app.cli, app.path, action, app.analysis_overrides.current.revision,
		app.analysis_overrides.draft, app.analysis_overrides.results)
}

fn run_analysis_overrides(cli string, binary string, action string, revision string, draft string) !AnalysisOverridesSnapshot {
	if action == 'init' { run_parity_command(cli, ['project', 'init', binary])! }
	if action in ['apply', 'validate'] {
		if revision == '' {
			return error('Refresh the saved overrides before applying this draft.')
		}
		dir := os.join_path(os.temp_dir(), 'decomp-analysis-${rand.uuid_v4()}')
		os.mkdir(dir, mode: 0o700)!
		defer { os.rmdir_all(dir) or {} }
		file := os.join_path(dir, 'overrides.json')
		os.write_file(file, draft)!
		args := analysis_overrides_args(binary, action, file, revision)
		return json2.decode[AnalysisOverridesSnapshot](run_parity_command_with_limit(cli, args,
			analysis_overrides_output_limit)!)
	}
	return json2.decode[AnalysisOverridesSnapshot](run_parity_command_with_limit(cli,
		analysis_overrides_args(binary, action, '', revision), analysis_overrides_output_limit)!)
}

fn analysis_overrides_worker(cli string, binary string, action string, revision string, draft string, results chan AnalysisOverridesResult) {
	snapshot := run_analysis_overrides(cli, binary, action, revision, draft) or {
		results <- AnalysisOverridesResult{ action: action, error: err.msg() }
		ui2.request_refresh()
		return
	}
	results <- AnalysisOverridesResult{ action: action, snapshot: snapshot }
	ui2.request_refresh()
}

fn (mut app Workbench) collect_analysis_overrides() {
	mut result := AnalysisOverridesResult{}
	if app.analysis_overrides.results.try_pop(mut result) != .success { return }
	if !app.analysis_overrides.receive(result) { return }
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

fn (mut app Workbench) handle_analysis_overrides_event(event string) bool {
	if event == 'workspace-analysis-overrides' {
		app.page = .analysis_overrides
		if app.analysis_overrides.address == '' {
			app.analysis_overrides.address = app.selected_function_address()
		}
		app.ensure_analysis_overrides()
		return true
	}
	if app.page != .analysis_overrides { return false }
	match event {
		'analysis-overrides-effective' { app.analysis_overrides.show_log = false }
		'analysis-overrides-log' { app.analysis_overrides.show_log = true }
		'analysis-overrides-refresh' { app.run_analysis_overrides_action('refresh') }
		'analysis-overrides-init' {
			if app.analysis_overrides.loaded && !app.analysis_overrides.current.has_project {
				app.run_analysis_overrides_action('init')
			}
		}
		'analysis-overrides-apply', 'analysis-overrides-validate' {
			if app.analysis_overrides_available() && app.analysis_overrides.current.has_project {
				app.analysis_overrides.edit(ui2.text(analysis_overrides_draft_id))
				app.run_analysis_overrides_action(event.all_after('analysis-overrides-'))
			}
		}
		analysis_overrides_draft_id {
			if app.analysis_overrides_available() && app.analysis_overrides.current.has_project {
				app.analysis_overrides.edit(ui2.text(analysis_overrides_draft_id))
			}
		}
		analysis_overrides_address_id, analysis_overrides_end_id {
			if app.analysis_overrides_available() {
				if event == analysis_overrides_address_id {
					app.analysis_overrides.address = ui2.text(event)
				} else {
					app.analysis_overrides.end = ui2.text(event)
				}
			}
		}
		'analysis-overrides-current' {
			if app.analysis_overrides_available() {
				app.analysis_overrides.address = app.selected_function_address()
				app.analysis_overrides.end = ''
			}
		}
		else {
			if !event.starts_with('analysis-overrides-example:') { return false }
			if !app.analysis_overrides_available() || !app.analysis_overrides.current.has_project {
				return true
			}
			example := analysis_override_example(event.all_after(':'), app.analysis_overrides.address,
				app.analysis_overrides.end, app.architecture, app.format) or {
				app.analysis_overrides.error = err.msg()
				return true
			}
			draft := append_analysis_example(app.analysis_overrides.draft, example) or {
				app.analysis_overrides.error = err.msg()
				return true
			}
			app.analysis_overrides.edit(draft)
			if event.all_after(':') == 'signature' {
				app.analysis_overrides.note = 'Added an editable signature example with one scalar parameter. Adjust its parameters, storage and result before applying.'
			}
		}
	}
	return true
}
