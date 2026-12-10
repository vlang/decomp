module main

import json2
import pipeline

fn comparison_options(a &Args) !pipeline.Options {
	return pipeline.Options{
		input:           input_options(a)!
		no_project:      true
		gap_scan:        !a.has('no-gap-scan')
		no_debug:        a.has('no-debug')
		no_string_names: true
		libsig:          pipeline.LibsigOptions{ off: true }
	}
}

fn run_compare(a &Args) ! {
	options := comparison_options(a)!
	before := pipeline.open(&a.positionals[0], &options)!
	after := pipeline.open(&a.positionals[1], &options)!
	report := pipeline.compare(&before, &after)!
	if a.has('json') {
		println(json2.encode(report))
		return
	}
	println('status\tevidence\tcode\tmoved\tcandidates\tbefore_address\tbefore_name\tafter_address\tafter_name')
	for row in report.functions {
		left := if function := row.before {
			'${function.address}\t${json2.encode(function.name)}'
		} else {
			'\t'
		}
		right := if function := row.after {
			'${function.address}\t${json2.encode(function.name)}'
		} else {
			'\t'
		}
		println('${row.status}\t${row.evidence}\t${row.code}\t${row.moved}\t${row.candidates}\t${left}\t${right}')
	}
}
