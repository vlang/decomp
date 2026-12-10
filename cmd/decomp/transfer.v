module main

import crypto.sha256
import json2
import os
import pipeline
import project

fn run_transfer(a &Args) ! {
	expected := a.option('expect-plan')
	if a.has('expect-plan') && (!a.has('apply') || expected == '') {
		return error('--expect-plan requires a revision and --apply')
	}
	options := comparison_options(a)!
	before := pipeline.open(&a.positionals[0], &options)!
	after := pipeline.open(&a.positionals[1], &options)!
	source := if a.has('source-project') {
		a.option('source-project')
	} else {
		'${before.path}.fdproj'
	}
	destination := if a.has('project') { a.option('project') } else { '${after.path}.fdproj' }
	if source.len == 0 || destination.len == 0 {
		return error('project directories cannot be empty')
	}
	if os.real_path(source) == os.real_path(destination) {
		return error('transfer requires distinct project directories')
	}
	before_source := before.img.source_bytes()
	after_source := after.img.source_bytes()
	from := project.load(&source, &before_source, false)!
	before_identity := before.img.input_identity()
	from.validate_input_identity(&before_identity, before.img.requires_input_identity())!
	mut guard := project.lock_edits(&destination, !a.has('apply'))!
	defer { guard.release() }
	mut to := project.load(&destination, &after_source, false)!
	after_identity := after.img.input_identity()
	to.validate_input_identity(&after_identity, after.img.requires_input_identity())!
	mut plan := pipeline.transfer_annotations(&before, &after, &from, &to)!
	// Hash the records and merged header as well as the visible rows so the
	// revision also covers differences in provenance and dependent types.
	if a.has('json') || expected != '' {
		receipt := from.sha256 + to.sha256 + json2.encode(&plan)
		plan.report.revision = sha256.sum(receipt.bytes()).hex()
	}
	if expected != '' && expected != plan.report.revision {
		return error('Transfer preview is stale. Preview the transfer again before applying.')
	}
	if a.has('apply') {
		to.append_transferred(&plan.records, &plan.types, pipeline.image_project_abi(&after.img))!
		plan.report.written = plan.report.planned
	}
	report := &plan.report
	if a.has('json') {
		println(json2.encode(report))
		return
	}
	println('status\tsource\tdestination\tproperty\tvalue\texisting\tevidence\tcode\treason')
	for row in report.rows {
		println('${row.status}\t${row.from}\t${row.to}\t${row.property}\t${json2.encode(row.value)}\t${json2.encode(row.existing)}\t${row.evidence}\t${row.code}\t${json2.encode(row.reason)}')
	}
	println('planned ${report.planned}, written ${report.written}')
}
