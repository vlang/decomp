module main

import os
import pipeline
import project

fn run_analysis(a &Args) ! {
	edit := a.has('record') || a.has('from')
	if a.has('record') && a.has('from') { return error('supply exactly one of --record or --from') }
	if (a.has('expect-analysis') || a.has('dry-run')) && !edit {
		return error('--expect-analysis and --dry-run require an analysis edit')
	}
	if a.has('expect-analysis') && a.option('expect-analysis').len == 0 {
		return error('--expect-analysis needs a revision')
	}
	session := pipeline.analysis_project(&a.file, &pipeline.Options{ input: input_options(a)!, project_dir: a.option('project'), force: a.has('force'), gap_scan: !a.has('no-gap-scan'), no_debug: a.has('no-debug'), pdb_path: a.option('pdb'), no_string_names: a.has('no-strnames'), libsig: pipeline.LibsigOptions{ off: a.has('no-libsig'), files: a.libsig_files.clone(), only_files: a.has('libsig-only') } })!
	if !edit {
		if a.has('json') {
			println(session.analysis_json(false, 0))
		} else {
			print(session.project.analysis_text)
		}
		return
	}
	text := if a.has('from') {
		path := a.option('from')
		if !os.is_file(path) || os.file_size(path) > 16 * 1024 * 1024 {
			return error('analysis input must be a regular file of at most 16 MiB')
		}
		os.read_file(path)!
	} else {
		a.option('record')
	}
	records := project.parse_analysis_records(&text)!
	expected := a.option('expect-analysis')
	change := session.change_analysis(&records, &expected, a.has('dry-run'))!
	if a.has('json') {
		println(change.session.analysis_json(a.has('dry-run'), if a.has('dry-run') {
			0
		} else {
			records.len
		}))
	} else {
		println('${if a.has('dry-run') { 'validated' } else { 'saved' }} ${records.len} analysis record(s); ${change.session.program.functions.len} functions reanalyzed; revision ${change.session.project.analysis_revision()}')
	}
}
