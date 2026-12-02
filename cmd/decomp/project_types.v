module main

import image
import json2
import os
import pipeline
import project

struct ProjectTypes {
	has_project bool
	text        string
	revision    string
}

fn run_project_types(a &Args, path &string) ! {
	replace := a.has('replace-from')
	if a.has('expect-types') && (!replace || a.option('expect-types') == '') {
		return error('--expect-types requires a revision and --replace-from')
	}
	bytes := os.read_bytes(a.file)!
	if !replace && !os.exists(*path) {
		if !a.has('json') { return error('no project at ${*path}') }
		println(json2.encode(ProjectTypes{}))
		return
	}
	mut guard := project.lock_edits(path, !replace)!
	defer { guard.release() }
	loader_options := load_options(a)!
	img := image.parse_with_options(bytes.clone(), &loader_options)!
	image.verify_project_loader(path.clone(), &img)!
	mut p := project.load(path, &bytes, a.has('force'))!
	if replace {
		source := a.option('replace-from')
		text := project.read_type_header_file(&source)!
		expected := a.option('expect-types')
		p.replace_type_header(&text, &expected, pipeline.image_project_abi(&img))!
	}
	if a.has('json') {
		println(json2.encode(ProjectTypes{ has_project: true, text: p.types.clone(), revision: p.type_header_revision() }))
	} else {
		print(p.types)
	}
}
