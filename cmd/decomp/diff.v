module main

import image
import json2
import pipeline
import project
import strconv

fn run_diff(a &Args) ! {
	window := a.has('address')
	if window != a.has('length') { return error('give --address and --length together') }
	address_text := a.option('address')
	length_text := a.option('length')
	address := if window { project.parse_address(&address_text)! } else { u64(0) }
	length := if window { project.parse_address(&length_text)! } else { u64(0) }
	limit := if a.has('max-ranges') { strconv.atoi(a.option('max-ranges'))! } else { 1000 }
	input := input_options(a)!
	before := image.open_with_options(a.positionals[0].clone(), &input)!
	after := image.open_with_options(a.positionals[1].clone(), &input)!
	opts := pipeline.DiffOptions{
		relative:            a.has('relative')
		window:              window
		address:             address
		length:              length
		max_ranges:          limit
		references:          a.has('references')
		stack_references:    a.has('stack-references')
		register_references: a.has('register-references')
		instructions:        a.has('instructions')
	}
	mut report := pipeline.diff_programs(&before, &after, opts)!
	report.before_file = a.positionals[0].clone()
	report.after_file = a.positionals[1].clone()
	if a.has('projects') || a.has('source-project') || a.has('project') {
		attach_diff_projects(a, &before, &after, opts, mut report)!
	} else if a.has('data') {
		report.data = pipeline.diff_data(&before, &after, opts)!
	}
	if a.has('json') {
		println(json2.encode(report))
		return
	}
	println('coordinates\t${report.coordinates}')
	println('before\t${json2.encode(report.before_file)}\t${json2.encode(report.before)}')
	println('after\t${json2.encode(report.after_file)}\t${json2.encode(report.after)}')
	if window { println('window\t${report.start}\t${report.end}') }
	println('compared_bytes\t${report.compared_bytes}\nchanged_bytes\t${report.changed_bytes}\nadded_bytes\t${report.added_bytes}\nremoved_bytes\t${report.removed_bytes}\nomitted_byte_ranges\t${report.omitted_byte_ranges}')
	for row in report.byte_ranges {
		println('bytes\t${row.start}\t${row.length}\t${row.before_address}\t${row.after_address}\t${row.before_hex}\t${row.after_hex}')
	}
	for row in report.mappings {
		println('mapping\t${row.status}\t${row.start}\t${row.length}\t${json2.encode(row.before)}\t${json2.encode(row.after)}')
	}
	for row in report.metadata {
		println('metadata\t${row.status}\t${json2.encode(row.item)}')
	}
	if references := report.references {
		println('references_added\t${references.added}\nreferences_removed\t${references.removed}')
		for row in references.changes { println('reference\t${json2.encode(row)}') }
	}
	if instructions := report.instructions {
		println('instructions_added\t${instructions.added}\ninstructions_removed\t${instructions.removed}\ninstructions_changed\t${instructions.changed}')
		for row in instructions.changes { println('instruction\t${json2.encode(row)}') }
	}
	if data := report.data {
		println('data_added\t${data.added}\ndata_removed\t${data.removed}\ndata_changed\t${data.changed}')
		for row in data.changes { println('data\t${json2.encode(row)}') }
	}
	if projects := report.project {
		println('projects\t${json2.encode(projects.before)}\t${json2.encode(projects.after)}')
		for row in projects.annotations {
			println('annotation\t${row.status}\t${row.subject}\t${row.property}\t${json2.encode(row.before)}\t${json2.encode(row.after)}')
		}
		for row in projects.bookmarks {
			println('bookmark\t${row.status}\t${row.address}\t${json2.encode(row.before)}\t${json2.encode(row.after)}')
		}
		if header := projects.type_header {
			println('type_header\t${json2.encode(header.before)}\t${json2.encode(header.after)}')
		}
	}
}

fn attach_diff_projects(a &Args, before &image.Image, after &image.Image, opts pipeline.DiffOptions, mut report pipeline.ProgramDiff) ! {
	source := if a.has('source-project') {
		a.option('source-project')
	} else {
		'${a.positionals[0]}.fdproj'
	}
	destination := if a.has('project') { a.option('project') } else { '${a.positionals[1]}.fdproj' }
	if source.len == 0 || destination.len == 0 {
		return error('project directories cannot be empty')
	}
	before_source := before.source_bytes()
	after_source := after.source_bytes()
	left := project.load(&source, &before_source, false) or { return error('${source}: ${err.msg()}') }
	right := project.load(&destination, &after_source, false) or {
		return error('${destination}: ${err.msg()}')
	}
	before_identity := before.input_identity()
	after_identity := after.input_identity()
	left.validate_input_identity(&before_identity, before.requires_input_identity())!
	right.validate_input_identity(&after_identity, after.requires_input_identity())!
	report.project = pipeline.diff_projects(before, after, &left, &right, opts)!
	if a.has('data') {
		report.data = pipeline.diff_project_data(before, after, &left, &right, opts)!
	}
}
