// SPDX-License-Identifier: MIT
module project

import json2
import os
import strings
import time

const function_tags_file = 'function-tags.jsonl'
const function_tags_limit = 16 * 1024 * 1024

pub struct FunctionTag implements IClone {
pub mut:
	name      string
	comment   string
	functions []string
}

pub enum FunctionTagAction {
	create
	edit
	assign
	unassign
	delete
}

pub struct FunctionTagEdit {
pub:
	action      FunctionTagAction
	name        string
	replacement ?string
	comment     ?string
	address     string
}

fn validate_tag_fields(name &string, comment &string) ! {
	if name.len == 0 || name.len > 128 || name.trim_space() != *name
		|| name.bytes().any(it < 32 || it == 127) {
		return error('Tag names must be 1 to 128 bytes without control characters or surrounding spaces.')
	}
	if comment.len > 65536 || comment.contains('\x00') {
		return error('Tag comments must fit in 64 KiB and cannot contain NUL.')
	}
}

fn function_tag_addresses(doc &ProjectJson, node int) ![]string {
	if doc.nodes[node].kind != .array { return error('functions must be an array of addresses') }
	mut addresses := []string{}
	mut seen := map[u64]bool{}
	mut child := doc.nodes[node].first
	for child >= 0 {
		text := annotation_text(&doc.nodes[child])!
		address := annotation_address(&text)!
		if address in seen { return error('duplicate function address 0x${address:x}') }
		seen[address] = true
		addresses << '0x${address:x}'
		child = doc.nodes[child].next
	}
	addresses.sort()
	return addresses
}

fn parse_function_tag(text &string) !FunctionTag {
	doc := project_json(text)!
	if doc.nodes[0].kind != .object { return error('a function tag must be a JSON object') }
	mut tag := FunctionTag{}
	mut node := doc.nodes[0].first
	for node >= 0 {
		field := &doc.nodes[node]
		match field.key {
			'name' { tag.name = annotation_text(field)! }
			'comment' { tag.comment = annotation_text(field)! }
			'functions' { tag.functions = function_tag_addresses(&doc, node)! }
			else { return error('unsupported function tag field ${field.key}') }
		}
		node = field.next
	}
	validate_tag_fields(&tag.name, &tag.comment)!
	return tag
}

pub fn (p &Project) function_tags() ![]FunctionTag {
	p.ensure_current_generation()!
	path := regular_project_file(&p.path, function_tags_file)!
	text := read_bounded(path, function_tags_limit, true)!
	mut tags := []FunctionTag{}
	mut seen := map[string]bool{}
	for i, line in text.split_into_lines() {
		if line.trim_space() == '' { continue }
		tag := parse_function_tag(&line) or { return error('${path}:${i + 1}: ${err.msg()}') }
		if tag.name in seen { return error('${path}:${i + 1}: duplicate tag ${tag.name}') }
		seen[tag.name.clone()] = true
		tags << tag
	}
	tags.sort(a.name < b.name)
	p.ensure_current_generation()!
	return tags
}

fn (p &Project) write_function_tags(tags &[]FunctionTag) ! {
	mut buffer := strings.new_builder(1024)
	for tag in *tags {
		buffer.writeln(json2.encode(&tag))
		if buffer.len > function_tags_limit { return error('Function tags exceed 16 MiB.') }
	}
	text := buffer.str()
	final := regular_project_file(&p.path, function_tags_file)!
	dir := os.join_path(p.path, '.function-tags-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(dir.clone(), mode: 0o700)!
	defer { os.rmdir_all(dir) or {} }
	staged := stage_project_file(&dir, function_tags_file, &text, &final)!
	replace_project_file(&staged, &final)!
}

fn function_tag_index(tags &[]FunctionTag, name &string) int {
	for i in 0 .. tags.len {
		if (*tags)[i].name == *name { return i }
	}
	return -1
}

// The caller holds the edit lock. Reload under that lock so independent edits
// to the catalog and assignments keep each other's changes.
pub fn (p &Project) edit_function_tag(edit &FunctionTagEdit) ![]FunctionTag {
	if !p.verified { return error('Editing tags requires a verified project.') }
	empty := ''
	validate_tag_fields(&edit.name, &empty)!
	mut tags := p.function_tags()!
	if apply_function_tag(edit, mut tags)! {
		tags.sort(a.name < b.name)
		p.write_function_tags(&tags)!
	}
	return tags
}

fn apply_function_tag(edit &FunctionTagEdit, mut tags []FunctionTag) !bool {
	index := function_tag_index(&tags, &edit.name)
	if edit.action == .create {
		comment := edit.comment or { '' }
		validate_tag_fields(&edit.name, &comment)!
		if index >= 0 {
			if tags[index].comment == comment { return false }
			return error('Tag ${edit.name} already exists.')
		}
		tags << FunctionTag{ name: edit.name.clone(), comment: comment.clone() }
	} else if index < 0 {
		if edit.action in [.delete, .unassign] { return false }
		return error('No tag named ${edit.name}.')
	} else if edit.action == .delete {
		tags.delete(index)
	} else {
		mut tag := tags[index].clone()
		if edit.action == .edit {
			name := edit.replacement or { tag.name.clone() }
			comment := edit.comment or { tag.comment.clone() }
			validate_tag_fields(&name, &comment)!
			if name == tag.name && comment == tag.comment { return false }
			if name != tag.name && function_tag_index(&tags, &name) >= 0 {
				return error('Tag ${name} already exists.')
			}
			tag.name = name.clone()
			tag.comment = comment.clone()
		} else {
			address := annotation_address(&edit.address)!
			canonical := '0x${address:x}'
			member := tag.functions.index(canonical)
			if edit.action == .assign {
				if member >= 0 { return false }
				tag.functions << canonical
				tag.functions.sort()
			} else {
				if member < 0 { return false }
				tag.functions.delete(member)
			}
		}
		tags[index] = tag
	}
	return true
}
