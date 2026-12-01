module main

import json2
import ui2

enum TransferJob {
	idle
	creating
	previewing
	applying
}

struct TransferRow {
	from     string
	to       string
	property string
	value    string
	existing string
	evidence string
	code     string
	status   string
	reason   string
}

struct TransferReport {
	planned int
	written int
	rows    []TransferRow
mut:
	revision string
}

struct TransferResult {
	report TransferReport
	err    string
}

struct TransferView {
mut:
	job      TransferJob
	report   TransferReport
	note     string
	filter   string
	matches  []int
	selected int = -1
	scroll   f64
	viewport f64
	visible  ui2.VirtualListRange
	results  chan TransferResult = chan TransferResult{cap: 1}
}

fn (app &Workbench) transfer_available() bool {
	return app.format != '' && app.program_diff.target != '' && app.path != app.program_diff.target
		&& app.transfer.job == .idle && !app.program_diff.busy && has_workbench_project(app.path)
}

fn (app &Workbench) transfer_can_apply() bool {
	report := &app.transfer.report
	return app.transfer_available() && app.diff_projects_available() && report.revision != ''
		&& report.planned > 0 && report.written == 0
}

fn (app &Workbench) transfer_args(job TransferJob) []string {
	if job == .creating {
		return ['project', 'init', app.program_diff.target]
	}
	mut args := ['transfer', app.path, app.program_diff.target, '--json']
	if job == .applying {
		args << ['--apply', '--expect-plan', app.transfer.report.revision]
	}
	return args
}

fn (mut app Workbench) start_transfer(job TransferJob) {
	if !app.transfer_available() { return }
	has_target := has_workbench_project(app.program_diff.target)
	if (job == .creating && has_target) || (job == .previewing && !has_target)
		|| (job == .applying && !app.transfer_can_apply()) {
		return
	}
	if job == .previewing {
		app.transfer.report = TransferReport{}
		app.filter_transfer_rows('')
	}
	app.transfer.job = job
	app.transfer.note = ''
	spawn transfer_worker(app.cli, app.transfer_args(job), job, app.transfer.results)
}

fn transfer_worker(cli string, args []string, job TransferJob, results chan TransferResult) {
	result := run_transfer_job(cli, args, job) or { TransferResult{ err: err.msg() } }
	results <- result
	ui2.request_refresh()
}

fn run_transfer_job(cli string, args []string, job TransferJob) !TransferResult {
	output := run_parity_command(cli, args)!
	if job == .creating { return TransferResult{} }
	report := json2.decode[TransferReport](output) or {
		return error('Invalid annotation transfer report: ${err.msg()}')
	}
	if report.revision == '' {
		return error('The transfer report is missing its preview revision.')
	}
	return TransferResult{ report: report }
}

fn (mut app Workbench) collect_transfer_updates() {
	mut update := TransferResult{}
	if app.transfer.results.try_pop(mut update) != .success { return }
	job := app.transfer.job
	app.transfer.job = .idle
	if update.err != '' {
		app.transfer.report.revision = ''
		app.transfer.note = update.err
		return
	}
	if job == .creating {
		app.transfer.note = 'Destination project created.'
		return
	}
	app.transfer.report = update.report
	app.filter_transfer_rows('')
	app.transfer.note = if job == .applying {
		app.clear_diff_result()
		'Applied ${update.report.written} project updates.'
	} else if update.report.planned == 0 {
		'No project updates are ready to apply.'
	} else {
		'${update.report.planned} project updates ready to apply.'
	}
}

fn (mut app Workbench) filter_transfer_rows(filter string) {
	mut matches := []int{cap: app.transfer.report.rows.len}
	for index, row in app.transfer.report.rows {
		if filter == '' || filter == row.status { matches << index }
	}
	app.transfer.filter = filter
	app.transfer.matches = matches
	app.transfer.selected = if matches.len == 0 { -1 } else { matches[0] }
	app.transfer.scroll = 0
	ui2.scroll_to_offset(transfer_list_id, 0)
}

fn (mut app Workbench) handle_transfer_event(event string) bool {
	if event == 'workspace-transfer' {
		app.page = .transfer
		return true
	}
	if app.page != .transfer || !event.starts_with('transfer-') { return false }
	match event {
		'transfer-create' { app.start_transfer(.creating) }
		'transfer-preview' { app.start_transfer(.previewing) }
		'transfer-apply' { app.start_transfer(.applying) }
		else {
			if event.starts_with('transfer-filter:') {
				app.filter_transfer_rows(event.all_after(':'))
			} else if event.starts_with('transfer-row:') {
				index := event.all_after(':').int()
				if index >= 0 && index < app.transfer.report.rows.len {
					app.transfer.selected = index
				}
			} else {
				return false
			}
		}
	}
	return true
}
