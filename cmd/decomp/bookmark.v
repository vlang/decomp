module main

import image
import json2
import project

fn run_bookmark(a &Args) ! {
	action := a.positionals[1].clone()
	if action !in ['list', 'set', 'remove'] { return error('unknown bookmark action ${action}') }
	list := action == 'list'
	has_address := a.has('address')
	if !list && !has_address { return error('bookmark ${action} requires --address') }
	if !list && a.has('json') { return error('--json applies only to bookmark list') }
	if action != 'set' && a.has('comment') {
		return error('--comment applies only to bookmark set')
	}
	address_text := a.option('address')
	address := if has_address { project.parse_address(&address_text)! } else { u64(0) }
	kind := if a.has('type') { a.option('type') } else { 'Note' }
	category := a.option('category')
	path := project_path(a)
	if path.len == 0 { return error('project directory cannot be empty') }
	input := input_options(a)!
	img := image.open_with_options(a.file.clone(), &input)!
	if action == 'set' && img.mapping_at(address) == none {
		return error('bookmark address 0x${address:x} is unmapped')
	}
	mut guard := project.lock_edits(&path, list)!
	defer { guard.release() }
	source_bytes := img.source_bytes()
	p := project.load(&path, &source_bytes, false)!
	identity := img.input_identity()
	p.validate_input_identity(&identity, img.requires_input_identity())!
	if list {
		list_bookmarks(&p, a, address, &kind, &category)!
		return
	}
	comment := a.option('comment')
	mark := project.Bookmark{ address: address, kind: kind, category: category, comment: comment }
	p.edit_bookmark(&mark, action == 'remove')!
}

fn list_bookmarks(p &project.Project, a &Args, address u64, kind &string, category &string) ! {
	entries := p.bookmarks()!
	mut rows := []project.BookmarkRow{}
	for entry in entries {
		if (a.has('address') && entry.address != address) || (a.has('type') && entry.kind != *kind)
			|| (a.has('category') && entry.category != *category) {
			continue
		}
		rows << entry.row()
	}
	if a.has('json') {
		println(json2.encode(rows))
		return
	}
	println('address\ttype\tcategory\tcomment')
	for row in rows {
		println('${row.address}\t${json2.encode(row.kind)}\t${json2.encode(row.category)}\t${json2.encode(row.comment)}')
	}
}
