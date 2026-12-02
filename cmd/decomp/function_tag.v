module main

import json2
import image
import pipeline
import project

fn run_function_tag(a &Args) ! {
	action := a.positionals[1].clone()
	if action !in ['list', 'create', 'edit', 'assign', 'unassign', 'delete'] {
		return error('unknown function-tag action ${action}')
	}
	name := a.option('name').trim_space()
	if (action != 'list' || a.has('name')) && name == '' {
		return error('function-tag ${action} requires a nonempty --name')
	}
	has_address := a.has('address')
	if (has_address && action !in ['list', 'assign', 'unassign'])
		|| (!has_address && action in ['assign', 'unassign']) {
		return error('--address is required for assign and unassign and optional for list')
	}
	if a.has('new-name') && action != 'edit' { return error('--new-name applies only to edit') }
	if a.has('comment') && action !in ['create', 'edit'] {
		return error('--comment applies only to create and edit')
	}
	if action == 'edit' && !a.has('new-name') && !a.has('comment') {
		return error('edit requires --new-name or --comment')
	}
	input := a.option('address')
	address := if has_address { project.parse_address(&input)! } else { u64(0) }
	canonical := if has_address { '0x${address:x}' } else { '' }
	if action == 'assign' {
		// Tags attach to entries, never to an interior byte or a data address.
		session := pipeline.open(&a.file, &pipeline.Options{ load: load_options(a)!, no_project: true })!
		_ := session.program.function_at(address) or {
			return error('No function starts at ${canonical}.')
		}
		image.verify_project_loader(project_path(a), &session.img)!
		bytes := session.img.source_bytes()
		function_tag_in_project(a, &bytes, &action, &name, &canonical)!
		return
	}
	loader_options := load_options(a)!
	img := image.open_with_options(a.file.clone(), &loader_options)!
	image.verify_project_loader(project_path(a), &img)!
	bytes := img.source_bytes()
	function_tag_in_project(a, &bytes, &action, &name, &canonical)!
}

fn function_tag_in_project(a &Args, bytes &[]u8, action &string, name &string, address &string) ! {
	path := project_path(a)
	if path == '' { return error('project directory cannot be empty') }
	mut guard := project.lock_edits(&path, *action == 'list')!
	defer { guard.release() }
	p := project.load(&path, bytes, false)!
	if *action == 'list' {
		tags := p.function_tags()!
		mut rows := []project.FunctionTag{}
		for tag in tags {
			if (name.len > 0 && tag.name != *name) || (address.len > 0 && *address !in tag.functions) {
				continue
			}
			rows << tag.clone()
		}
		print_function_tags(&rows, a.has('json'))
		return
	}
	mode := match *action {
		'create' { project.FunctionTagAction.create }
		'edit' { project.FunctionTagAction.edit }
		'assign' { project.FunctionTagAction.assign }
		'unassign' { project.FunctionTagAction.unassign }
		else { project.FunctionTagAction.delete }
	}
	tags := p.edit_function_tag(&project.FunctionTagEdit{
		action:      mode
		name:        name.clone()
		replacement: if a.has('new-name') {
			?string(a.option('new-name').trim_space())
		} else {
			none
		}
		comment:     if a.has('comment') { ?string(a.option('comment')) } else { none }
		address:     address.clone()
	})!
	if a.has('json') { print_function_tags(&tags, true) }
}

fn print_function_tags(tags &[]project.FunctionTag, json bool) {
	if json {
		println(json2.encode(tags))
		return
	}
	println('name\tcomment\tfunctions')
	for tag in *tags {
		println('${json2.encode(tag.name)}\t${json2.encode(tag.comment)}\t${tag.functions.join(',')}')
	}
}
